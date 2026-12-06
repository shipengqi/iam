package policysnapshot

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/groupgrant"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	iamrbac "github.com/iam-platform/iam/packages/go/rbac"
	"gorm.io/gorm"
)

// GormSource 是 auth-service 侧的策略只读 adapter，实现 rbac 的四个 Store 接口。
// 策略表由 admin-apiserver 写入（CRUD），auth-service 只读——两服务共用同一 DB，
// 变更经 MQ policy.changed 广播失效，TTL 兜底。
//
// 与 admin 侧 GormPolicyStore 口径一致：角色用 code、软删跳过、租户经
// db.QueryTenant 隔离；tenantID 作为快照键只做一致性校验，不用于覆盖 ctx。
// GrantSource 是组来源绑定的 seam；生产由 groupgrant.Reader 实现，测试可注入。
type GrantSource interface {
	Load(ctx context.Context, tenantID string) ([]iamrbac.RoleBinding, error)
}

type GormSource struct {
	store  *db.Store
	grants GrantSource
}

func NewGormSource(store *db.Store) *GormSource {
	return NewGormSourceWithGrants(store, groupgrant.NewReader(store))
}

// NewGormSourceWithGrants 只用于替换组来源 seam；用户绑定与其余策略仍走 Gorm。
func NewGormSourceWithGrants(store *db.Store, grants GrantSource) *GormSource {
	return &GormSource{store: store, grants: grants}
}

var (
	_ iamrbac.PolicyStore        = (*GormSource)(nil)
	_ iamrbac.OrgTreeStore       = (*GormSource)(nil)
	_ iamrbac.RoleHierarchyStore = (*GormSource)(nil)
	_ iamrbac.ABACPolicyStore    = (*GormSource)(nil)
)

// ErrTenantMismatch 表示快照键与 ctx 租户不一致（声明值不能覆盖 ctx）。
// 与 db 包共享同一错误，方便调用方用 errors.Is 统一识别。
var ErrTenantMismatch = db.ErrTenantMismatch

// checkTenant 保证快照键与 ctx 租户一致（与 admin tenantForDeclared 同语义）。
func (s *GormSource) checkTenant(ctx context.Context, tenantID string) error {
	if s == nil || s.store == nil || tenantID == "" {
		return db.ErrTenantContextMissing
	}
	fromCtx, err := db.ResolveTenant(ctx)
	if err != nil {
		return err
	}
	if fromCtx != tenantID {
		return ErrTenantMismatch
	}
	return nil
}

func (s *GormSource) LoadPolicies(ctx context.Context, tenantID string) ([]iamrbac.Policy, error) {
	if err := s.checkTenant(ctx, tenantID); err != nil {
		return nil, err
	}
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var links []domain.RolePermission
	if err := scoped.Find(&links).Error; err != nil {
		return nil, err
	}
	if len(links) == 0 {
		return []iamrbac.Policy{}, nil
	}
	roleIDs, permIDs := uniqueIDs(links)
	roleCodes, err := s.loadRoleCodes(ctx, roleIDs)
	if err != nil {
		return nil, err
	}
	permScoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var perms []domain.Permission
	if err := permScoped.Select("id, code, action, effect").Where("id IN ?", permIDs).Find(&perms).Error; err != nil {
		return nil, err
	}
	permMap := make(map[string]domain.Permission, len(perms))
	for _, p := range perms {
		permMap[p.ID] = p
	}
	out := make([]iamrbac.Policy, 0, len(links))
	for _, link := range links {
		code, ok := roleCodes[link.RoleID]
		perm, ok2 := permMap[link.PermissionID]
		if !ok || !ok2 {
			continue
		}
		out = append(out, iamrbac.PolicyFromPermission(tenantID, code, perm.Code, perm.Action, perm.Effect))
	}
	return out, nil
}

func (s *GormSource) LoadRoleBindings(ctx context.Context, tenantID string) ([]iamrbac.RoleBinding, error) {
	if err := s.checkTenant(ctx, tenantID); err != nil {
		return nil, err
	}
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var bindings []domain.RoleBinding
	if err := membership.EffectiveBindings(scoped).Find(&bindings).Error; err != nil {
		return nil, err
	}
	roleIDs := make([]string, 0, len(bindings))
	seenRole := map[string]bool{}
	for _, b := range bindings {
		if !seenRole[b.RoleID] {
			seenRole[b.RoleID] = true
			roleIDs = append(roleIDs, b.RoleID)
		}
	}
	roleCodes, err := s.loadRoleCodes(ctx, roleIDs)
	if err != nil {
		return nil, err
	}
	out := make([]iamrbac.RoleBinding, 0, len(bindings))
	for _, b := range bindings {
		code, ok := roleCodes[b.RoleID]
		if !ok {
			continue
		}
		out = append(out, iamrbac.RoleBinding{
			TenantID: tenantID, Subject: b.UserID, Role: code,
			OrgID: b.OrgID, Inherit: b.Inherit, ExpiresAt: b.ExpiresAt,
		})
	}
	// 组来源是快照的一部分：加载失败必须让整次快照失败，不能沿用旧绑定放行。
	if s.grants != nil {
		groupBindings, err := s.grants.Load(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		out = append(out, groupBindings...)
	}
	return dedupeBindings(out), nil
}

// dedupeBindings 合并用户直绑与组展开后的同语义绑定；去重键与展开器一致。
func dedupeBindings(in []iamrbac.RoleBinding) []iamrbac.RoleBinding {
	type key struct {
		subject, role, orgID, expires string
		inherit                       bool
	}
	seen := make(map[key]bool, len(in))
	out := make([]iamrbac.RoleBinding, 0, len(in))
	for _, b := range in {
		expiry := ""
		if b.ExpiresAt != nil {
			expiry = b.ExpiresAt.UTC().Format(time.RFC3339Nano)
		}
		k := key{b.Subject, b.Role, b.OrgID, expiry, b.Inherit}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, b)
	}
	return out
}

func (s *GormSource) LoadOrgPaths(ctx context.Context, tenantID string) (map[string]string, error) {
	if err := s.checkTenant(ctx, tenantID); err != nil {
		return nil, err
	}
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var orgs []domain.Org
	if err := scoped.Select("id, path").Find(&orgs).Error; err != nil {
		return nil, err
	}
	paths := make(map[string]string, len(orgs))
	for _, org := range orgs {
		paths[org.ID] = org.Path
	}
	return paths, nil
}

func (s *GormSource) LoadRoleHierarchy(ctx context.Context, tenantID string) (*iamrbac.RoleHierarchy, error) {
	if err := s.checkTenant(ctx, tenantID); err != nil {
		return nil, err
	}
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var roles []domain.Role
	if err := scoped.Select("id, code, parent_id, scope_type, org_id").Find(&roles).Error; err != nil {
		return nil, err
	}
	// Adapter only: hand the current role rows to RoleHierarchy, which owns
	// compatibility, ancestor traversal and cycle handling.
	nodes := make([]iamrbac.RoleNode, 0, len(roles))
	for _, role := range roles {
		nodes = append(nodes, iamrbac.RoleNode{
			ID: role.ID, Code: role.Code, ParentID: role.ParentID,
			ScopeType: role.ScopeType, OrgID: role.OrgID,
		})
	}
	return iamrbac.NewRoleHierarchy(nodes), nil
}

func (s *GormSource) LoadABACPolicies(ctx context.Context, tenantID string) ([]iamrbac.ABACPolicy, error) {
	if err := s.checkTenant(ctx, tenantID); err != nil {
		return nil, err
	}
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var rows []domain.ABACPolicy
	if err := scoped.Where("enabled = ?", true).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]iamrbac.ABACPolicy, 0, len(rows))
	for _, row := range rows {
		conditions := map[string]any{}
		if row.ConditionJSON != "" {
			if err := json.Unmarshal([]byte(row.ConditionJSON), &conditions); err != nil {
				return nil, err
			}
		}
		out = append(out, iamrbac.ABACPolicy{
			ID: row.ID, TenantID: row.TenantID, Effect: row.Effect,
			Resource: row.Resource, Action: row.Action, Conditions: conditions,
			Priority: row.Priority, Enabled: row.Enabled,
		})
	}
	return out, nil
}

func (s *GormSource) loadRoleCodes(ctx context.Context, roleIDs []string) (map[string]string, error) {
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var roles []domain.Role
	if err := scoped.Select("id, code").Where("id IN ? AND deleted_at IS NULL", roleIDs).Find(&roles).Error; err != nil {
		return nil, err
	}
	codes := make(map[string]string, len(roles))
	for _, role := range roles {
		codes[role.ID] = role.Code
	}
	return codes, nil
}

// LoadRoleExclusions 把持久化的角色 ID 对投影成 rbac 使用的角色 code 对。
// 角色缺失是可信数据损坏，返回错误让快照加载失败，而不是静默丢掉 SoD 规则。
func (s *GormSource) LoadRoleExclusions(ctx context.Context, tenantID string) ([]iamrbac.RoleExclusion, error) {
	if err := s.checkTenant(ctx, tenantID); err != nil {
		return nil, err
	}
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var rows []domain.RoleExclusion
	if err := scoped.Where("tenant_id = ?", tenantID).Find(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return []iamrbac.RoleExclusion{}, nil
	}
	roleIDs := make([]string, 0, len(rows)*2)
	seen := map[string]bool{}
	for _, row := range rows {
		for _, id := range []string{row.RoleAID, row.RoleBID} {
			if !seen[id] {
				seen[id] = true
				roleIDs = append(roleIDs, id)
			}
		}
	}
	codes, err := s.loadRoleCodes(ctx, roleIDs)
	if err != nil {
		return nil, err
	}
	out := make([]iamrbac.RoleExclusion, 0, len(rows))
	for _, row := range rows {
		a, okA := codes[row.RoleAID]
		b, okB := codes[row.RoleBID]
		if !okA || !okB {
			return nil, fmt.Errorf("policysnapshot: role exclusion %s references missing role", row.ID)
		}
		if a > b {
			a, b = b, a
		}
		out = append(out, iamrbac.RoleExclusion{TenantID: tenantID, RoleA: a, RoleB: b})
	}
	return out, nil
}

func uniqueIDs(links []domain.RolePermission) ([]string, []string) {
	roleIDs, permIDs := []string{}, []string{}
	seenRole, seenPerm := map[string]bool{}, map[string]bool{}
	for _, link := range links {
		if !seenRole[link.RoleID] {
			seenRole[link.RoleID] = true
			roleIDs = append(roleIDs, link.RoleID)
		}
		if !seenPerm[link.PermissionID] {
			seenPerm[link.PermissionID] = true
			permIDs = append(permIDs, link.PermissionID)
		}
	}
	return roleIDs, permIDs
}

// LoadVersion deliberately uses the primary connection and distinguishes a
// missing authority row from version zero.
func (s *GormSource) LoadVersion(ctx context.Context, tenantID string) (int64, error) {
	if err := s.checkTenant(ctx, tenantID); err != nil {
		return 0, err
	}
	var version int64
	err := s.store.WithinSystem(ctx, "authoritative policy version", func(_ context.Context, q *gorm.DB) error {
		var row domain.Tenant
		if err := q.Select("id, policy_version").First(&row, "id = ? AND deleted_at IS NULL", tenantID).Error; err != nil {
			return err
		}
		version = row.PolicyVersion
		return nil
	})
	return version, err
}
func (s *GormSource) LoadSnapshot(ctx context.Context, tenantID string) (iamrbac.PolicyView, error) {
	var view iamrbac.PolicyView
	if err := s.checkTenant(ctx, tenantID); err != nil {
		return view, err
	}
	err := s.store.Within(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}, func(ctx context.Context) error {
		var err error
		view.Version, err = s.LoadVersion(ctx, tenantID)
		if err != nil {
			return err
		}
		view.Policies, err = s.LoadPolicies(ctx, tenantID)
		if err != nil {
			return err
		}
		view.Bindings, err = s.LoadRoleBindings(ctx, tenantID)
		if err != nil {
			return err
		}
		view.OrgPaths, err = s.LoadOrgPaths(ctx, tenantID)
		if err != nil {
			return err
		}
		view.RoleHierarchy, err = s.LoadRoleHierarchy(ctx, tenantID)
		if err != nil {
			return err
		}
		view.ABACPolicies, err = s.LoadABACPolicies(ctx, tenantID)
		if err != nil {
			return err
		}
		view.Exclusions, err = s.LoadRoleExclusions(ctx, tenantID)
		return err
	})
	if err != nil {
		return iamrbac.PolicyView{}, err
	}
	return view, nil
}

var (
	_ iamrbac.AuthoritativePolicyStore = (*GormSource)(nil)
	_ iamrbac.RoleExclusionStore       = (*GormSource)(nil)
)
