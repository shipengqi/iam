// Package datascope derives the executable data scope of an authenticated
// subject from authoritative policy data. Browser headers only select within
// this scope; they never create or widen it.
package datascope

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/groupgrant"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"github.com/iam-platform/iam/packages/go/rbac"
)

type requestMemoKey struct{}

type policyViewKey struct {
	tenantID string
	subject  string
}

type requestMemo struct {
	mu    sync.Mutex
	views map[policyViewKey]rbac.PolicyView
}

// WithRequestMemo attaches a per-request PolicyView cache to ctx so multiple
// scope derivations within the same HTTP request reuse one consistent read
// snapshot instead of re-querying 7 policy tables per permission.
//
// In-transaction reads (db.InTransaction(ctx) == true) always bypass this memo
// so authoritative transactional rechecks never observe stale pre-tx state.
func WithRequestMemo(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Value(requestMemoKey{}).(*requestMemo); ok {
		return ctx
	}
	return context.WithValue(ctx, requestMemoKey{}, &requestMemo{
		views: make(map[policyViewKey]rbac.PolicyView, 2),
	})
}

func requestMemoFrom(ctx context.Context) *requestMemo {
	if ctx == nil || db.InTransaction(ctx) {
		return nil
	}
	memo, _ := ctx.Value(requestMemoKey{}).(*requestMemo)
	return memo
}

// Scope is the rbac module's organization scope. The judgement itself lives in
// packages/go/rbac so the auth-service Enforcer and this admin adapter cannot
// drift on effect, hierarchy or permission coordinates.
type Scope = rbac.SubjectScope

// VisibleOrgIDs projects the observable organization set onto the two shapes a
// SQL predicate needs. orgs is every organization where a row is visible;
// inheritOrgs keeps only those whose whole subtree is visible, because an
// inheriting grant acts on the subtree and is therefore observable only when
// the caller can see all of it (the same rule as Scope.Covers(org, true)).
//
// A tenant-wide scope returns (nil, nil): callers must not add an organization
// restriction in that case. A scope without any organization returns two empty
// slices, which callers must treat as "no row can match" rather than as
// "no filter".
func VisibleOrgIDs(scope Scope) (orgs, inheritOrgs []string) {
	if scope.TenantWide {
		return nil, nil
	}
	orgs = scope.OrgIDs()
	inheritOrgs = make([]string, 0, len(orgs))
	if len(orgs) == 0 {
		return orgs, inheritOrgs
	}

	// 一次前缀回溯算出「子树不完整」的组织：任何不在范围内的组织都会让它
	// 的所有祖先失去完整子树。这与逐个调用 Covers(org, true) 等价，
	// 但复杂度是 O(n·depth) 而不是 O(n²)。
	byPath := make(map[string]string, len(scope.Paths))
	for id, path := range scope.Paths {
		byPath[strings.TrimSuffix(path, "/")] = id
	}
	incomplete := make(map[string]bool)
	for id, path := range scope.Paths {
		if scope.Allows(id) {
			continue
		}
		for node := strings.TrimSuffix(path, "/"); node != ""; {
			if ancestor, ok := byPath[node]; ok && scope.Allows(ancestor) {
				incomplete[ancestor] = true
			}
			idx := strings.LastIndex(node, "/")
			if idx < 1 {
				break
			}
			node = node[:idx]
		}
	}
	for _, orgID := range orgs {
		// 缺路径就无法证明子树范围，按不可观测处理（Covers 同规则）。
		if scope.Paths[orgID] == "" || incomplete[orgID] {
			continue
		}
		inheritOrgs = append(inheritOrgs, orgID)
	}
	return orgs, inheritOrgs
}

// Resolver is the read adapter behind the rbac scope judgement. It assembles
// one consistent policy view from the owning repository; all rules are owned
// by rbac.ScopeForPolicy.
type Resolver struct{ store *db.Store }

func New(store *db.Store) *Resolver { return &Resolver{store: store} }

// ResolveContext resolves the subject already bound by the auth middleware.
// Missing identity fails closed; it never falls back to request headers.
func (r *Resolver) ResolveContext(ctx context.Context, resource, action string) (Scope, error) {
	subject, ok := domain.UserIDFromContext(ctx)
	if !ok || subject == "" {
		return Scope{}, ErrSubjectMissing
	}
	return r.Resolve(ctx, subject, resource, action)
}

// Resolve builds the scope for subject/resource/action. resource is the
// semantic permission coordinate (permissions.code), never a route template.
func (r *Resolver) Resolve(ctx context.Context, subject, resource, action string) (Scope, error) {
	if r == nil || r.store == nil || subject == "" || resource == "" || action == "" {
		return Scope{}, ErrInvalidInput
	}
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return Scope{}, err
	}
	// An authoritative platform grant verified by auth-service for this request
	// confers tenant-wide authority on the approved target tenant (ADR-0002).
	if domain.HasPlatformAuthority(ctx) {
		if ctxSubject, ok := domain.UserIDFromContext(ctx); ok && ctxSubject == subject {
			return Scope{TenantID: tenantID, TenantWide: true}, nil
		}
	}

	view, err := r.policyView(ctx, tenantID, subject)
	if err != nil {
		return Scope{}, err
	}
	return rbac.ScopeForPolicy(view, tenantID, subject, resource, action), nil
}

func (r *Resolver) policyView(ctx context.Context, tenantID, subject string) (rbac.PolicyView, error) {
	memo := requestMemoFrom(ctx)
	key := policyViewKey{tenantID: tenantID, subject: subject}
	if memo != nil {
		memo.mu.Lock()
		cached, ok := memo.views[key]
		memo.mu.Unlock()
		if ok {
			return cached, nil
		}
	}

	q, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return rbac.PolicyView{}, err
	}

	var roles []domain.Role
	if err := q.Select("id, code, parent_id, scope_type, org_id").Find(&roles).Error; err != nil {
		return rbac.PolicyView{}, err
	}
	nodes := make([]rbac.RoleNode, 0, len(roles))
	rolesByID := make(map[string]string, len(roles))
	for _, role := range roles {
		rolesByID[role.ID] = role.Code
		nodes = append(nodes, rbac.RoleNode{
			ID: role.ID, Code: role.Code, ParentID: role.ParentID,
			ScopeType: role.ScopeType, OrgID: role.OrgID,
		})
	}

	var links []domain.RolePermission
	if err := q.Find(&links).Error; err != nil {
		return rbac.PolicyView{}, err
	}
	var perms []domain.Permission
	if err := q.Find(&perms).Error; err != nil {
		return rbac.PolicyView{}, err
	}
	permByID := make(map[string]domain.Permission, len(perms))
	for _, p := range perms {
		permByID[p.ID] = p
	}
	policies := make([]rbac.Policy, 0, len(links))
	for _, link := range links {
		roleCode, ok := rolesByID[link.RoleID]
		perm, ok2 := permByID[link.PermissionID]
		if !ok || !ok2 {
			continue
		}
		policies = append(policies, rbac.PolicyFromPermission(tenantID, roleCode, perm.Code, perm.Action, perm.Effect))
	}

	var rows []domain.RoleBinding
	if err := membership.EffectiveBindings(q).Where("user_id = ?", subject).Find(&rows).Error; err != nil {
		return rbac.PolicyView{}, err
	}
	bindings := make([]rbac.RoleBinding, 0, len(rows))
	for _, row := range rows {
		roleCode, ok := rolesByID[row.RoleID]
		if !ok {
			continue
		}
		bindings = append(bindings, rbac.RoleBinding{
			TenantID: tenantID, Subject: row.UserID, Role: roleCode,
			OrgID: row.OrgID, Inherit: row.Inherit, ExpiresAt: row.ExpiresAt,
		})
	}
	// Group-derived grants are part of the same authoritative view the
	// Enforcer consumes. They must widen this scope identically.
	grants, err := groupgrant.NewReader(r.store).LoadForSubject(ctx, tenantID, subject)
	if err != nil {
		return rbac.PolicyView{}, err
	}
	bindings = append(bindings, grants...)

	var orgs []domain.Org
	if err := q.Select("id, path").Find(&orgs).Error; err != nil {
		return rbac.PolicyView{}, err
	}
	paths := make(map[string]string, len(orgs))
	for _, org := range orgs {
		paths[org.ID] = org.Path
	}

	// 互斥角色与判定面同源：SoD 只在命中的作用域内拒绝，但数据范围必须
	// 知道规则存在，否则「CheckInOrg 拒绝、范围仍然展开」就是一条越权读路径。
	var exclusionRows []domain.RoleExclusion
	if err := q.Find(&exclusionRows).Error; err != nil {
		return rbac.PolicyView{}, err
	}
	exclusions := make([]rbac.RoleExclusion, 0, len(exclusionRows))
	for _, row := range exclusionRows {
		a, okA := rolesByID[row.RoleAID]
		b, okB := rolesByID[row.RoleBID]
		if !okA || !okB {
			// 角色缺失是可信数据损坏：静默丢掉规则会让 SoD 失效。
			return rbac.PolicyView{}, fmt.Errorf("datascope: role exclusion %s references missing role", row.ID)
		}
		if a > b {
			a, b = b, a
		}
		exclusions = append(exclusions, rbac.RoleExclusion{TenantID: tenantID, RoleA: a, RoleB: b})
	}

	view := rbac.PolicyView{
		Policies: policies, Bindings: bindings, OrgPaths: paths,
		RoleHierarchy: rbac.NewRoleHierarchy(nodes),
		Exclusions:    exclusions,
	}
	if memo != nil {
		memo.mu.Lock()
		memo.views[key] = view
		memo.mu.Unlock()
	}
	return view, nil
}
