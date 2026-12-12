package service

import (
	"context"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	iamrbac "github.com/iam-platform/iam/packages/go/rbac"
)

// GroupEffectiveReader 是授权快照使用的同一个展开器；管理端查询不得另写
// 一套「看起来像」的权限推导。
type GroupEffectiveReader interface {
	LoadForGroup(ctx context.Context, tenantID, groupID string) ([]iamrbac.RoleBinding, error)
}

// 组绑定写/读入口的语义权限坐标（admincontract 路由 ID）。与 authorize
// 中间件读的是同一份声明，HTTP 模板只是传输。
const (
	routeCreateGroupBinding = "createGroupBinding"
	routeDeleteGroupBinding = "deleteGroupBinding"
	routeListGroupBindings  = "listGroupBindings"
	routeListGroupGrants    = "listGroupEffectiveGrants"
	routeListGroupsForGrant = "listGroups"
)

// GroupGrantService 是组 → 角色绑定的管理面深模块：请求形状校验、授权闸门
// 在这里，引用校验与 uow 编排由仓储在同一事务内完成；有效授权查询复用授权
// 快照的展开器。
//
// 组绑定恒为租户级：一个组可以包含租户内任意组织的成员，把角色授予组等于把
// 角色授予这些成员。因此它既不能被组织级管理员写入，也不能被组织级管理员
// 观察到——组织范围对这类对象没有诚实的可见行。
//
// SoD 不在写侧重复判定：判定单位是「组展开后的每个成员」，需要嵌套组成员图
// 加上每个成员的其他绑定，写侧自己算一遍就等于再写一套展开器（本模块明确
// 禁止）。组绑定会进入权威授权快照，rbac 快照对每个 subject 独立执行互斥角色
// 判定，命中即拒绝该主体的全部权限，因此运行时结论仍然成立。
type GroupGrantService struct {
	repo      repository.GroupGrantRepository
	effective GroupEffectiveReader
	scopes    ScopeResolver
}

func NewGroupGrantService(repo repository.GroupGrantRepository, effective GroupEffectiveReader, scopes ScopeResolver) *GroupGrantService {
	if repo == nil {
		panic("service: group grant repository is required")
	}
	// 缺少权威范围时不能降级成「放行」：组绑定是提权原语，必须 fail-closed。
	if scopes == nil {
		panic("service: group grant scope resolver is required")
	}
	return &GroupGrantService{repo: repo, effective: effective, scopes: scopes}
}

type GroupBindingInput struct {
	GroupID   string     `json:"group_id"`
	RoleID    string     `json:"role_id"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

type GroupEffectiveGrant struct {
	UserID    string     `json:"user_id"`
	Role      string     `json:"role"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// writeAuthority 要求租户级管理范围。组织级管理员即使持有 group-binding
// 写权限，也不能改动租户级对象：否则任一分支管理员都能把自己管辖组的角色
// 提升为租户级角色。
func (s *GroupGrantService) writeAuthority(ctx context.Context, routeID string) error {
	scope, err := resolveRouteScope(ctx, s.scopes, routeID)
	if err != nil {
		return err
	}
	if !scope.TenantWide {
		return forbidden("group role bindings are tenant-level objects and require tenant-level authority")
	}
	return nil
}

// readAuthority 返回调用方是否可以观察租户级组绑定。不可判定一律 503，
// 组织级范围返回 false（调用方得到空集合，而不是别人的绑定）。
func (s *GroupGrantService) readAuthority(ctx context.Context, routeID string) (bool, error) {
	scope, err := resolveRouteScope(ctx, s.scopes, routeID)
	if err != nil {
		return false, err
	}
	return scope.TenantWide, nil
}

// authorizeRoleGrant 是权限超集校验：调用方必须自己持有角色携带的每条
// 权限（含继承链上的），且是租户级持有。否则一个只拿到 group-binding:create
// 的运维账号就能把任意高权角色挂到组上，再由组成员身份间接获得这些权限。
//
// deny 权限不产生能力，只削减能力，因此不需要持有即可挂载。
func (s *GroupGrantService) authorizeRoleGrant(ctx context.Context, roleID string) error {
	permissions, err := s.repo.EffectiveRolePermissions(ctx, roleID)
	if err != nil {
		return err
	}
	for _, permission := range permissions {
		if iamrbac.NormalizeEffect(permission.Effect) == "deny" {
			continue
		}
		scope, err := s.resolveScope(ctx, permission.Code, iamrbac.ActionForPermissionCode(permission.Code, permission.Action))
		if err != nil {
			return err
		}
		if !scope.TenantWide {
			return forbidden("cannot grant a role carrying permissions the operator does not hold tenant-wide")
		}
	}
	return nil
}

func (s *GroupGrantService) resolveScope(ctx context.Context, resource, action string) (datascope.Scope, error) {
	scope, err := s.scopes.ResolveContext(ctx, resource, action)
	if err != nil {
		return datascope.Scope{}, scopeFailure(err)
	}
	return scope, nil
}

func (s *GroupGrantService) Create(ctx context.Context, in GroupBindingInput) (*domain.GroupRoleBinding, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	groupID, roleID := strings.TrimSpace(in.GroupID), strings.TrimSpace(in.RoleID)
	if groupID == "" || roleID == "" {
		return nil, errValidation("group_id and role_id are required")
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(time.Now().UTC()) {
		return nil, errValidation("expires_at must be in the future")
	}
	// 闸门在读取任何目标之前收敛：越权调用无法据响应判断组或角色是否存在。
	if err := s.writeAuthority(ctx, routeCreateGroupBinding); err != nil {
		return nil, err
	}
	if err := s.authorizeRoleGrant(ctx, roleID); err != nil {
		return nil, err
	}
	binding := &domain.GroupRoleBinding{
		TenantID: tenantID, GroupID: groupID, RoleID: roleID, ExpiresAt: in.ExpiresAt,
	}
	if err := s.repo.Create(ctx, binding); err != nil {
		return nil, err
	}
	return binding, nil
}

func (s *GroupGrantService) Revoke(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return errValidation("binding id is required")
	}
	if err := s.writeAuthority(ctx, routeDeleteGroupBinding); err != nil {
		return err
	}
	return s.repo.Revoke(ctx, id)
}

func (s *GroupGrantService) List(ctx context.Context, groupID string) ([]domain.GroupRoleBinding, error) {
	visible, err := s.readAuthority(ctx, routeListGroupBindings)
	if err != nil {
		return nil, err
	}
	if !visible {
		return []domain.GroupRoleBinding{}, nil
	}
	return s.repo.List(ctx, strings.TrimSpace(groupID))
}

func (s *GroupGrantService) ListGroups(ctx context.Context, offset, limit int) ([]domain.SCIMGroup, error) {
	visible, err := s.readAuthority(ctx, routeListGroupsForGrant)
	if err != nil {
		return nil, err
	}
	if !visible {
		return []domain.SCIMGroup{}, nil
	}
	return s.repo.ListGroups(ctx, offset, limit)
}

// EffectiveGrants 返回某组当前实际授予的用户/角色；只展示，不参与授权判定。
func (s *GroupGrantService) EffectiveGrants(ctx context.Context, groupID string) ([]GroupEffectiveGrant, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	groupID = strings.TrimSpace(groupID)
	if groupID == "" {
		return nil, errValidation("group_id is required")
	}
	visible, err := s.readAuthority(ctx, routeListGroupGrants)
	if err != nil {
		return nil, err
	}
	if !visible {
		return []GroupEffectiveGrant{}, nil
	}
	if s.effective == nil {
		return nil, response.NewAPIError(response.CodeInternal, "group grant reader not configured", nil)
	}
	grants, err := s.effective.LoadForGroup(ctx, tenantID, groupID)
	if err != nil {
		return nil, err
	}
	out := make([]GroupEffectiveGrant, 0, len(grants))
	for _, grant := range grants {
		out = append(out, GroupEffectiveGrant{UserID: grant.Subject, Role: grant.Role, ExpiresAt: grant.ExpiresAt})
	}
	return out, nil
}
