package service

import (
	"context"
	"strings"
	"time"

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

// GroupGrantService 是组 → 角色绑定的管理面深模块：请求形状校验在这里，
// 引用校验与 uow 编排由仓储在同一事务内完成；有效授权查询复用授权快照的展开器。
type GroupGrantService struct {
	repo      repository.GroupGrantRepository
	effective GroupEffectiveReader
}

func NewGroupGrantService(repo repository.GroupGrantRepository, effective GroupEffectiveReader) *GroupGrantService {
	if repo == nil {
		panic("service: group grant repository is required")
	}
	return &GroupGrantService{repo: repo, effective: effective}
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
	return s.repo.Revoke(ctx, id)
}

func (s *GroupGrantService) List(ctx context.Context, groupID string) ([]domain.GroupRoleBinding, error) {
	return s.repo.List(ctx, strings.TrimSpace(groupID))
}

func (s *GroupGrantService) ListGroups(ctx context.Context, offset, limit int) ([]domain.SCIMGroup, error) {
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
