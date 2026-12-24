package service

import (
	"context"
	"strings"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/sod"
	iamrbac "github.com/iam-platform/iam/packages/go/rbac"
)

// RBACAdminService 提供角色/权限/绑定写操作的校验与编排：
// 仓储 Unit of Work 同事务提交数据、policy_version 与 outbox。
// ServiceAccountLookup 是绑定校验对机器主体的最小依赖：按 svc_ subject 找同租户的
// client_credentials app。由 AppRepository adapter 实现，避免 RBAC 服务依赖 app 服务。
type ServiceAccountLookup interface {
	GetByServiceAccountID(ctx context.Context, subject string) (*domain.App, error)
}

type RBACAdminService struct {
	repo      repository.RBACRepository
	authority *RoleAuthority
	users     repository.UserRepository // 用于校验绑定引用实体属于当前租户
	orgs      repository.OrgRepository
	apps      ServiceAccountLookup
	scopes    ScopeResolver     // D2: authoritative data scope for management actions
	catalog   DelegationCatalog // D2: paired role/scope delegation catalog
}

// NewRBACAdminService requires the complete authority graph at construction.
// A service without an authoritative scope resolver or delegation catalog must
// not exist: every write path depends on both, and no nil branch may silently
// turn a check into a pass.
func NewRBACAdminService(repo repository.RBACRepository, users repository.UserRepository,
	orgs repository.OrgRepository, scopes ScopeResolver, catalog DelegationCatalog) *RBACAdminService {
	if users == nil || orgs == nil || scopes == nil || catalog == nil {
		panic("service: RBAC entity lookup and delegation authority are required")
	}
	var authority *RoleAuthority
	if repo != nil {
		authority = NewRoleAuthority(repo, repo, repo, scopes)
	}
	return &RBACAdminService{repo: repo, authority: authority, users: users, orgs: orgs, scopes: scopes, catalog: catalog}
}

// WithServiceAccounts 注入机器主体查询 seam；未注入时 svc_ subject 绑定被拒绝（fail-closed）。
func (s *RBACAdminService) WithServiceAccounts(apps ServiceAccountLookup) *RBACAdminService {
	s.apps = apps
	return s
}

// Scoped read methods live in rbac_admin_reads.go so the same module owns
// what an admin may observe and what an admin may change.

// RoleInput 角色写端点请求体。
type RoleInput struct {
	ScopeType   string `json:"scope_type"`
	Code        string `json:"code"`
	Name        string `json:"name"`
	Description string `json:"description"`
	ParentID    string `json:"parent_id"`
}

// PermissionInput 权限点写端点请求体。
type PermissionInput struct {
	Code        string `json:"code"`
	Resource    string `json:"resource"`
	Action      string `json:"action"`
	Effect      string `json:"effect"`
	Description string `json:"description"`
}

// BindingInput 用户-角色绑定请求体。
type BindingInput struct {
	UserID  string `json:"user_id"`
	RoleID  string `json:"role_id"`
	OrgID   string `json:"org_id"`
	Inherit bool   `json:"inherit"`
}

func (s *RBACAdminService) CreateRole(ctx context.Context, in RoleInput) (*domain.Role, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	code := strings.TrimSpace(in.Code)
	if strings.EqualFold(code, "superadmin") {
		return nil, errValidation("superadmin is reserved for independent platform authorization")
	}
	scope := in.ScopeType
	if scope == "" {
		scope = domain.ScopeOrganization
	}
	if scope != domain.ScopeOrganization && scope != domain.ScopeTenant {
		return nil, errValidation("invalid role scope")
	}
	if code == "" {
		return nil, errValidation("role code is required")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = code
	}
	role := &domain.Role{TenantID: tenantID, ScopeType: scope, Code: code, Name: name,
		Description: in.Description, ParentID: in.ParentID}
	if err := s.authorizeRoleRoute(ctx, "createRole"); err != nil {
		return nil, err
	}
	if err := s.validateParent(ctx, tenantID, role, ""); err != nil {
		return nil, err
	}
	if err := s.repo.CreateRole(ctx, role); err != nil {
		return nil, mapConflict(err, "role code already exists")
	}
	return role, nil
}

func (s *RBACAdminService) UpdateRole(ctx context.Context, id string, in RoleInput) (*domain.Role, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.authorizeRoleRoute(ctx, "updateRole"); err != nil {
		return nil, err
	}
	role, err := s.repo.GetRole(ctx, id)
	if err != nil {
		return nil, mapNotFound(err, "role not found")
	}
	if role.TenantID != tenantID {
		return nil, repository.ErrTenantMismatch
	}
	if strings.TrimSpace(in.Code) == "" {
		return nil, errValidation("role code is required")
	}
	if strings.EqualFold(strings.TrimSpace(in.Code), "superadmin") {
		return nil, errValidation("superadmin is reserved for independent platform authorization")
	}
	if in.ScopeType != "" && in.ScopeType != role.ScopeType {
		return nil, errValidation("role scope is immutable; create and explicitly regrant a new role")
	}
	previousParentID := role.ParentID
	role.Code, role.Name = in.Code, in.Name
	role.Description, role.ParentID = in.Description, in.ParentID
	if role.Name == "" {
		role.Name = role.Code
	}
	if err := s.validateParent(ctx, tenantID, role, previousParentID); err != nil {
		return nil, err
	}
	if err := s.repo.UpdateRole(ctx, role); err != nil {
		return nil, mapConflict(err, "role code already exists")
	}
	return role, nil
}

func (s *RBACAdminService) DeleteRole(ctx context.Context, id string) error {
	_, err := s.repo.GetRole(ctx, id)
	if err != nil {
		return mapNotFound(err, "role not found")
	}
	if err := s.authorizeRoleRoute(ctx, "deleteRole"); err != nil {
		return err
	}
	if err := s.repo.DeleteRole(ctx, id); err != nil {
		return err
	}
	return nil
}

func (s *RBACAdminService) CreatePermission(ctx context.Context, in PermissionInput) (*domain.Permission, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	code := strings.TrimSpace(in.Code)
	resource := strings.TrimSpace(in.Resource)
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if code == "" || resource == "" || action == "" {
		return nil, errValidation("permission code, resource and action are required")
	}
	effect, err := iamrbac.ValidateEffect(in.Effect)
	if err != nil {
		return nil, errValidation(err.Error())
	}
	p := &domain.Permission{TenantID: tenantID, Code: code, Resource: resource,
		Action: action, Effect: effect, Description: in.Description}
	// 权限点定义是租户级事实：能新增权限点就能造出任意能力坐标，因此与角色
	// 维护同一道租户级闸门，而不是只看 permission:create 这一个动作。
	if err := s.authorizeRoleRoute(ctx, "createPermission"); err != nil {
		return nil, err
	}
	if err := s.repo.CreatePermission(ctx, p); err != nil {
		return nil, mapConflict(err, "permission code already exists")
	}
	return p, nil
}

func (s *RBACAdminService) DeletePermission(ctx context.Context, id string) error {
	// 删除权限点会静默削弱或放开所有引用它的角色的能力，要求租户级维护范围；
	// 若目标为 deny 权限点，删除它等同于从所有引用角色撤销拒绝规则、放开对应能力，
	// 必须同时校验操作者持有该能力坐标的租户级权限。
	if err := s.authorizeRoleRoute(ctx, "deletePermission"); err != nil {
		return err
	}
	p, err := s.repo.GetPermission(ctx, id)
	if err != nil {
		return mapNotFound(err, "permission not found")
	}
	if iamrbac.NormalizeEffect(p.Effect) == "deny" {
		if err := s.authorizePermissionAuthority(ctx, domain.ScopeTenant, p); err != nil {
			return err
		}
	}
	if err := s.repo.DeletePermission(ctx, id); err != nil {
		return err
	}
	return nil
}

// CreateRoleExclusion 发布互斥角色规则。角色 ID 必须属于当前租户，顺序由 sod 规范。
func (s *RBACAdminService) CreateRoleExclusion(ctx context.Context, roleA, roleB string) (*domain.RoleExclusion, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	rule, err := sod.Normalize(roleA, roleB)
	if err != nil {
		return nil, errValidation("role exclusions must contain two distinct roles")
	}
	// 互斥规则是租户级策略：发布或撤销一条规则会改变每个持有这两个角色的
	// 主体的有效权限，因此要求租户级维护范围。
	if err := s.authorizeRoleRoute(ctx, "createRoleExclusion"); err != nil {
		return nil, err
	}
	for _, roleID := range []string{rule.RoleA, rule.RoleB} {
		role, err := s.repo.GetRole(ctx, roleID)
		if err != nil {
			return nil, mapNotFound(err, "role not found")
		}
		if role.TenantID != tenantID {
			return nil, repository.ErrTenantMismatch
		}
	}
	existing, err := s.repo.ListRoleExclusions(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, row := range existing {
		if row.RoleAID == rule.RoleA && row.RoleBID == rule.RoleB {
			return nil, response.NewAPIError(response.CodeConflict, "role exclusion already exists", nil)
		}
	}
	row := &domain.RoleExclusion{TenantID: tenantID, RoleAID: rule.RoleA, RoleBID: rule.RoleB}
	if err := s.repo.CreateRoleExclusion(ctx, row); err != nil {
		return nil, err
	}
	return row, nil
}

func (s *RBACAdminService) ListRoleExclusions(ctx context.Context) ([]domain.RoleExclusion, error) {
	if err := s.authorizeRoleRoute(ctx, "listRoleExclusions"); err != nil {
		return nil, err
	}
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.ListRoleExclusions(ctx, tenantID)
}

func (s *RBACAdminService) DeleteRoleExclusion(ctx context.Context, id string) error {
	// 撤销互斥规则会放开一条 SoD 约束，必须与发布同一道租户级闸门。
	if err := s.authorizeRoleRoute(ctx, "deleteRoleExclusion"); err != nil {
		return err
	}
	return mapNotFound(s.repo.DeleteRoleExclusion(ctx, id), "role exclusion not found")
}

func (s *RBACAdminService) CreateBinding(ctx context.Context, in BindingInput) (*domain.RoleBinding, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.UserID) == "" || strings.TrimSpace(in.RoleID) == "" {
		return nil, errValidation("user_id and role_id are required")
	}
	// 先执行调用方路由与目标作用域鉴权，避免无权限/越界调用方借 404/409 枚举租户内用户、组织或 SoD 规则。
	if err := s.preAuthorizeBindingScope(ctx, tenantID, in.OrgID, in.Inherit); err != nil {
		return nil, err
	}
	if err := s.validateBindingRefs(ctx, tenantID, in); err != nil {
		return nil, err
	}
	if err := s.authorizeBinding(ctx, "post", in.RoleID, in.OrgID, in.Inherit); err != nil {
		return nil, err
	}
	if err := s.enforceSOD(ctx, tenantID, in.UserID, in.RoleID); err != nil {
		return nil, err
	}
	b := &domain.RoleBinding{TenantID: tenantID, UserID: in.UserID, RoleID: in.RoleID,
		OrgID: in.OrgID, Inherit: in.Inherit}
	if err := s.repo.CreateBinding(ctx, b); err != nil {
		return nil, mapConflict(err, "role binding already exists")
	}
	return b, nil
}

// enforceSOD 在写侧阻止用户持有互斥角色；运行时 rbac 快照会再次独立判定，
// 避免历史数据或并发写入绕过这一层。
func (s *RBACAdminService) enforceSOD(ctx context.Context, tenantID, userID, roleID string) error {
	rows, err := s.repo.ListRoleExclusions(ctx, tenantID)
	if err != nil || len(rows) == 0 {
		return err
	}
	rules := make([]sod.Rule, 0, len(rows))
	for _, row := range rows {
		rule, err := sod.Normalize(row.RoleAID, row.RoleBID)
		if err != nil {
			return errValidation("stored role exclusion is invalid")
		}
		rules = append(rules, rule)
	}
	bindings, err := s.repo.ListBindings(ctx, userID, datascope.Scope{TenantWide: true})
	if err != nil {
		return err
	}
	held := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		if binding.TenantID == tenantID {
			held = append(held, binding.RoleID)
		}
	}
	if rule, ok := sod.FindConflict(roleID, held, rules); ok {
		return response.NewAPIError(response.CodeConflict, "mutually exclusive roles", map[string]any{
			"role_a": rule.RoleA, "role_b": rule.RoleB,
		})
	}
	return nil
}

// validateBindingRefs 校验绑定引用的实体存在且属于当前租户。
// 查询仓储在构造期注入；显式比较 TenantID 是为了防御不按 ctx 过滤的内存替身。
func (s *RBACAdminService) validateBindingRefs(ctx context.Context, tenantID string, in BindingInput) error {
	if strings.HasPrefix(in.UserID, "svc_") {
		if in.OrgID != "" || in.Inherit {
			return errValidation("service account bindings must be tenant-scoped")
		}
		if s.apps == nil {
			return errValidation("service account lookup is not configured")
		}
		app, err := s.apps.GetByServiceAccountID(ctx, in.UserID)
		if err != nil {
			return mapNotFound(err, "service account not found")
		}
		grants, err := unmarshalList(app.GrantTypes)
		if err != nil {
			return err
		}
		if app.TenantID != tenantID || !IsServiceAccount(grants) {
			return mapNotFound(repository.ErrNotFound, "service account not found")
		}
	} else {
		u, err := s.users.GetByID(ctx, in.UserID)
		if err != nil {
			return mapNotFound(err, "user not found")
		}
		if u.TenantID != tenantID {
			return repository.ErrTenantMismatch
		}
	}
	if strings.TrimSpace(in.OrgID) != "" {
		o, err := s.orgs.GetByID(ctx, in.OrgID)
		if err != nil {
			return mapNotFound(err, "org not found")
		}
		if o.TenantID != tenantID {
			return repository.ErrTenantMismatch
		}
	}
	// role 查询走同一 RBACRepository（scoped），跨租户 ID 返回 not found。
	role, err := s.repo.GetRole(ctx, in.RoleID)
	if err != nil {
		return mapNotFound(err, "role not found")
	}
	if role.TenantID != tenantID {
		return repository.ErrTenantMismatch
	}
	if strings.EqualFold(role.Code, "superadmin") {
		return errValidation("legacy superadmin roles cannot be newly bound")
	}
	return nil
}

func (s *RBACAdminService) DeleteBinding(ctx context.Context, id string) error {
	b, err := s.repo.GetBinding(ctx, id)
	if err != nil {
		return mapNotFound(err, "binding not found")
	}
	if err := s.authorizeBinding(ctx, "delete", b.RoleID, b.OrgID, b.Inherit); err != nil {
		return err
	}
	if err := s.repo.DeleteBinding(ctx, id); err != nil {
		return mapNotFound(err, "binding not found")
	}
	return nil
}

func (s *RBACAdminService) GrantPermission(ctx context.Context, roleID, permissionID string) error {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return err
	}
	if err := s.authorizeRoleRoute(ctx, "grantPermission"); err != nil {
		return err
	}
	if err := s.authorizePermissionGrant(ctx, roleID, permissionID); err != nil {
		return err
	}
	if err := s.repo.GrantPermission(ctx, tenantID, roleID, permissionID); err != nil {
		return err
	}
	return nil
}

func (s *RBACAdminService) RevokePermission(ctx context.Context, roleID, permissionID string) error {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return err
	}
	if err := s.authorizeRoleRoute(ctx, "revokePermission"); err != nil {
		return err
	}
	if err := s.authorizePermissionRevoke(ctx, roleID, permissionID); err != nil {
		return err
	}
	if err := s.repo.RevokePermission(ctx, tenantID, roleID, permissionID); err != nil {
		return err
	}
	return nil
}

func errValidation(msg string) error {
	return response.NewAPIError(response.CodeValidation, msg, nil)
}
