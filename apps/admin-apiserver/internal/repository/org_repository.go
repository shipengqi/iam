package repository

import (
	"context"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository/orgpath"
	"github.com/iam-platform/iam/packages/go/domain"
)

// OrgRepository 管理组织树，所有方法都在租户上下文内调用。
type OrgRepository interface {
	Create(ctx context.Context, org *domain.Org) error
	GetByID(ctx context.Context, id string) (*domain.Org, error)
	GetByPath(ctx context.Context, path string) (*domain.Org, error)
	ListByTenant(ctx context.Context, q string, offset, limit int) ([]domain.Org, error)
	// ListScoped 按权威组织数据范围在分页前过滤租户组织列表；空范围返回空集，不解释为全租户。
	ListScoped(ctx context.Context, scope datascope.Scope, q string, offset, limit int) ([]domain.Org, error)
	// ListDescendants 返回指定路径下的所有后代（含自身可选），用于树高校验与权限继承展开。
	ListDescendants(ctx context.Context, path string) ([]domain.Org, error)
	// ListDescendantsScoped 返回落入权威组织数据范围内的子树节点。
	ListDescendantsScoped(ctx context.Context, scope datascope.Scope, path string) ([]domain.Org, error)
	// CountUsers 统计组织下的直接用户数，用于删除约束检查。
	CountUsers(ctx context.Context, orgID string) (int64, error)
	// CountChildren 统计直接子节点数。
	CountChildren(ctx context.Context, path string) (int64, error)
	Update(ctx context.Context, org *domain.Org) error
	// RewritePaths 在节点移动后批量重写自身及后代的 path。
	// oldPrefix/newPrefix 由 orgpath.RewriteDescendantPath 计算。
	RewritePaths(ctx context.Context, oldPrefix, newPrefix string) error
	Delete(ctx context.Context, id string) error
	ExistsByCode(ctx context.Context, code string) (bool, error)
}

// MaxOrgDepth 组织树最大深度（根为 0），根下最多 5 级子组织。
// 限制异常深链，避免权限继承展开与组织树移动代价失控。
const MaxOrgDepth = 5

func ValidateChildPath(parentPath, id string) error {
	child := orgpath.ChildPath(parentPath, id)
	if orgpath.Depth(child) > MaxOrgDepth {
		return ErrOrgDepthLimit
	}
	return nil
}
