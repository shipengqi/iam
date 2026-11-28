package service

import (
	"context"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository/orgpath"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/domain"
)

// OrgService 处理组织树业务逻辑。
type OrgService struct {
	repo repository.OrgRepository
}

func NewOrgService(repo repository.OrgRepository) *OrgService {
	return &OrgService{repo: repo}
}

// Create 创建组织。ParentID 为空表示创建根组织。
func (s *OrgService) Create(ctx context.Context, input OrgCreateInput) (*domain.Org, error) {
	code := strings.TrimSpace(input.Code)
	name := strings.TrimSpace(input.Name)
	if code == "" || name == "" {
		return nil, response.NewAPIError(response.CodeValidation, "code and name are required", nil)
	}
	exists, err := s.repo.ExistsByCode(ctx, code)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, response.NewAPIError(response.CodeConflict, "org code already exists", nil)
	}

	var path string
	if input.ParentID == "" {
		path = orgpath.RootPath(newID("org"))
	} else {
		parent, err := s.repo.GetByID(ctx, input.ParentID)
		if err == repository.ErrNotFound {
			return nil, response.NewAPIError(response.CodeNotFound, "parent org not found", nil)
		}
		if err != nil {
			return nil, err
		}
		id := newID("org")
		path = orgpath.ChildPath(parent.Path, id)
		if orgpath.Depth(path) > repository.MaxOrgDepth {
			return nil, response.NewAPIError(response.CodeOrgDepthLimit, "org depth limit exceeded", map[string]int{
				"max": repository.MaxOrgDepth,
			})
		}
	}

	now := time.Now().UTC()
	org := &domain.Org{
		ID:        orgpath.LastID(path),
		TenantID:  tenantFromContext(ctx),
		ParentID:  input.ParentID,
		Path:      path,
		Name:      name,
		Code:      code,
		SortOrder: input.SortOrder,
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.repo.Create(ctx, org); err != nil {
		if err == repository.ErrDuplicateCode {
			return nil, response.NewAPIError(response.CodeConflict, "org code already exists", nil)
		}
		return nil, err
	}
	return org, nil
}

// Move 将组织移动到新父节点下，同步重写自身及所有后代的 path。
func (s *OrgService) Move(ctx context.Context, id, newParentID string) (*domain.Org, error) {
	org, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "org not found", nil)
	}
	if err != nil {
		return nil, err
	}

	newParentPath := ""
	if newParentID != "" {
		if newParentID == id {
			return nil, response.NewAPIError(response.CodeOrgCycle, "cannot move org under itself", nil)
		}
		parent, err := s.repo.GetByID(ctx, newParentID)
		if err == repository.ErrNotFound {
			return nil, response.NewAPIError(response.CodeNotFound, "parent org not found", nil)
		}
		if err != nil {
			return nil, err
		}
		// 不能把组织移动到自己的后代下（形成环）。
		if orgpath.IsDescendantOf(parent.Path, org.Path) {
			return nil, response.NewAPIError(response.CodeOrgCycle, "cannot move org under its descendant", nil)
		}
		newParentPath = parent.Path
	}

	newPath := orgpath.Reparent(org.Path, newParentPath, org.ID)
	if orgpath.Depth(newPath) > repository.MaxOrgDepth {
		return nil, response.NewAPIError(response.CodeOrgDepthLimit, "org depth limit exceeded", nil)
	}

	if newPath != org.Path {
		if err := s.repo.RewritePaths(ctx, org.Path, newPath); err != nil {
			return nil, err
		}
	}
	org.ParentID = newParentID
	org.Path = newPath
	org.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, org); err != nil {
		return nil, err
	}
	return org, nil
}

// Delete 删除组织，约束：不能有子组织，也不能有直接用户。
func (s *OrgService) Delete(ctx context.Context, id string) error {
	org, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return response.NewAPIError(response.CodeNotFound, "org not found", nil)
	}
	if err != nil {
		return err
	}
	children, err := s.repo.CountChildren(ctx, org.Path)
	if err != nil {
		return err
	}
	if children > 0 {
		return response.NewAPIError(response.CodeOrgHasChildren, "org has child organizations", map[string]int64{
			"children": children,
		})
	}
	users, err := s.repo.CountUsers(ctx, id)
	if err != nil {
		return err
	}
	if users > 0 {
		return response.NewAPIError(response.CodeOrgHasUsers, "org has users", map[string]int64{
			"users": users,
		})
	}
	return s.repo.Delete(ctx, id)
}

func (s *OrgService) Get(ctx context.Context, id string) (*domain.Org, error) {
	if strings.TrimSpace(id) == "" {
		return nil, response.NewAPIError(response.CodeValidation, "id is required", nil)
	}
	org, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "org not found", nil)
	}
	return org, err
}

func (s *OrgService) List(ctx context.Context, offset, limit int) ([]domain.Org, error) {
	if offset < 0 || limit <= 0 || limit > 200 {
		return nil, response.NewAPIError(response.CodeValidation, "invalid pagination", nil)
	}
	return s.repo.ListByTenant(ctx, offset, limit)
}

// Descendants 返回组织子树，用于权限继承展开。
func (s *OrgService) Descendants(ctx context.Context, id string) ([]domain.Org, error) {
	org, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "org not found", nil)
	}
	if err != nil {
		return nil, err
	}
	return s.repo.ListDescendants(ctx, org.Path)
}

type OrgCreateInput struct {
	ParentID  string `json:"parent_id,omitempty"`
	Name      string `json:"name"`
	Code      string `json:"code"`
	SortOrder int    `json:"sort_order,omitempty"`
}

func tenantFromContext(ctx context.Context) string {
	// Service 层由 Handler 保证租户上下文存在；此处防御性读取。
	tid, _ := domain.TenantIDFromContext(ctx)
	return tid
}
