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
type RBACAdminService struct {
	repo    repository.RBACRepository
	users   repository.UserRepository // 用于校验绑定引用实体属于当前租户
	orgs    repository.OrgRepository
	scopes  ScopeResolver     // D2: authoritative data scope for management actions
	catalog DelegationCatalog // D2: paired role/scope delegation catalog
}

func NewRBACAdminService(repo repository.RBACRepository) *RBACAdminService {
	return &RBACAdminService{repo: repo}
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

// SetEntityLookup 注入用户/组织查询仓储，用于 CreateBinding 的跨租户引用校验。
// 未注入时 CreateBinding 退化为不带引用校验（兼容仅测 RBAC 仓储的调用方），
// 生产由 main 注入以保证绑定不会引用到其他租户的 user/role/org。
func (s *RBACAdminService) SetEntityLookup(users repository.UserRepository, orgs repository.OrgRepository) {
	s.users, s.orgs = users, orgs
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
// 未注入查询仓储时跳过（仅影响未装配 main 的测试）；显式比较 TenantID 是为了
// 防御不按 ctx 过滤的内存替身，生产 GORM 仓储本身已 scoped。
func (s *RBACAdminService) validateBindingRefs(ctx context.Context, tenantID string, in BindingInput) error {
	if s.users != nil {
		u, err := s.users.GetByID(ctx, in.UserID)
		if err != nil {
			return err
		}
		if u.TenantID != tenantID {
			return repository.ErrTenantMismatch
		}
	}
	if s.orgs != nil && strings.TrimSpace(in.OrgID) != "" {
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
