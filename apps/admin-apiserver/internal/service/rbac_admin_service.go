package service

import (
	"context"
	"strings"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// RBACAdminService 提供角色/权限/绑定写操作的校验与编排：
// 仓储 Unit of Work 同事务提交数据、policy_version 与 outbox。
// ServiceAccountLookup 是绑定校验对机器主体的最小依赖：按 svc_ subject 找同租户的
// client_credentials app。由 AppRepository adapter 实现，避免 RBAC 服务依赖 app 服务。
type ServiceAccountLookup interface {
	GetByServiceAccountID(ctx context.Context, subject string) (*domain.App, error)
}

type RBACAdminService struct {
	repo    repository.RBACRepository
	users   repository.UserRepository // 用于校验绑定引用实体属于当前租户
	orgs    repository.OrgRepository
	apps    ServiceAccountLookup
	scopes  ScopeResolver     // D2: authoritative data scope for management actions
	catalog DelegationCatalog // D2: paired role/scope delegation catalog
}

func NewRBACAdminService(repo repository.RBACRepository, users repository.UserRepository,
	orgs repository.OrgRepository) *RBACAdminService {
	if users == nil || orgs == nil {
		panic("service: RBAC entity lookup is required")
	}
	return &RBACAdminService{repo: repo, users: users, orgs: orgs}
}

// WithServiceAccounts 注入机器主体查询 seam；未注入时 svc_ subject 绑定被拒绝（fail-closed）。
func (s *RBACAdminService) WithServiceAccounts(apps ServiceAccountLookup) *RBACAdminService {
	s.apps = apps
	return s
}

// The read half of this module owns what an admin may observe. Today the repo
// already answers these queries inside the tenant scope; keeping the methods
// here means later scoping or effective-grant policy has one place to land
// instead of being re-derived in each handler.
func (s *RBACAdminService) ListRoles(ctx context.Context, offset, limit int) ([]domain.Role, int64, error) {
	return s.repo.ListRoles(ctx, offset, limit)
}

func (s *RBACAdminService) ListPermissions(ctx context.Context, offset, limit int) ([]domain.Permission, int64, error) {
	return s.repo.ListPermissions(ctx, offset, limit)
}

func (s *RBACAdminService) ListBindings(ctx context.Context, userID string) ([]domain.RoleBinding, error) {
	return s.repo.ListBindings(ctx, userID)
}

func (s *RBACAdminService) ListRolePermissions(ctx context.Context, roleID string) ([]domain.RolePermission, error) {
	return s.repo.ListRolePermissions(ctx, roleID)
}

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
	if err := s.authorizeRoleMaintenance(ctx, RoleResource, "post"); err != nil {
		return nil, err
	}
	if err := s.validateParent(ctx, tenantID, role); err != nil {
		return nil, err
	}
	if err := s.repo.CreateRole(ctx, role); err != nil {
		return nil, err
	}
	return role, nil
}

func (s *RBACAdminService) UpdateRole(ctx context.Context, id string, in RoleInput) (*domain.Role, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	role, err := s.repo.GetRole(ctx, id)
	if err != nil {
		return nil, err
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
	role.Code, role.Name = in.Code, in.Name
	role.Description, role.ParentID = in.Description, in.ParentID
	if role.Name == "" {
		role.Name = role.Code
	}
	if err := s.authorizeRoleMaintenance(ctx, RoleResource, "patch"); err != nil {
		return nil, err
	}
	if err := s.validateParent(ctx, tenantID, role); err != nil {
		return nil, err
	}
	if err := s.repo.UpdateRole(ctx, role); err != nil {
		return nil, err
	}
	return role, nil
}

func (s *RBACAdminService) DeleteRole(ctx context.Context, id string) error {
	_, err := s.repo.GetRole(ctx, id)
	if err != nil {
		return err
	}
	if err := s.authorizeRoleMaintenance(ctx, RoleResource, "delete"); err != nil {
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
	p := &domain.Permission{TenantID: tenantID, Code: code, Resource: resource,
		Action: action, Description: in.Description}
	if err := s.repo.CreatePermission(ctx, p); err != nil {
		return nil, err
	}
	return p, nil
}

func (s *RBACAdminService) DeletePermission(ctx context.Context, id string) error {
	if err := s.repo.DeletePermission(ctx, id); err != nil {
		return err
	}
	return nil
}

func (s *RBACAdminService) CreateBinding(ctx context.Context, in BindingInput) (*domain.RoleBinding, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.UserID) == "" || strings.TrimSpace(in.RoleID) == "" {
		return nil, errValidation("user_id and role_id are required")
	}
	// 绑定引用的 user / role / org 必须属于当前租户。仓储的 CreateBinding 只校验
	// binding 自身的 TenantID（由 ctx 填入，恒等通过），不会校验被引实体；缺少这层
	// 校验就能把跨租户 userID/roleID/orgID 绑进本租户，形成越权或脏数据。
	// 用带租户上下文的 scoped 查询取回实体：跨租户 ID 查不到即返回 ErrNotFound。
	if err := s.validateBindingRefs(ctx, tenantID, in); err != nil {
		return nil, err
	}
	if err := s.authorizeBinding(ctx, "post", in.RoleID, in.OrgID, in.Inherit); err != nil {
		return nil, err
	}
	b := &domain.RoleBinding{TenantID: tenantID, UserID: in.UserID, RoleID: in.RoleID,
		OrgID: in.OrgID, Inherit: in.Inherit}
	if err := s.repo.CreateBinding(ctx, b); err != nil {
		return nil, err
	}
	return b, nil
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
			return err
		}
		grants, err := unmarshalList(app.GrantTypes)
		if err != nil {
			return err
		}
		if app.TenantID != tenantID || !IsServiceAccount(grants) {
			return repository.ErrNotFound
		}
	} else {
		u, err := s.users.GetByID(ctx, in.UserID)
		if err != nil {
			return err
		}
		if u.TenantID != tenantID {
			return repository.ErrTenantMismatch
		}
	}
	if strings.TrimSpace(in.OrgID) != "" {
		o, err := s.orgs.GetByID(ctx, in.OrgID)
		if err != nil {
			return err
		}
		if o.TenantID != tenantID {
			return repository.ErrTenantMismatch
		}
	}
	// role 查询走同一 RBACRepository（scoped），跨租户 ID 返回 not found。
	role, err := s.repo.GetRole(ctx, in.RoleID)
	if err != nil {
		return err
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
		return err
	}
	if err := s.authorizeBinding(ctx, "delete", b.RoleID, b.OrgID, b.Inherit); err != nil {
		return err
	}
	if err := s.repo.DeleteBinding(ctx, id); err != nil {
		return err
	}
	return nil
}

func (s *RBACAdminService) GrantPermission(ctx context.Context, roleID, permissionID string) error {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return err
	}
	if err := s.authorizeRoleMaintenance(ctx, RolePermResource, "post"); err != nil {
		return err
	}
	if err := s.authorizePermissionGrant(ctx, permissionID); err != nil {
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
	if err := s.authorizeRoleMaintenance(ctx, RolePermResource, "delete"); err != nil {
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
