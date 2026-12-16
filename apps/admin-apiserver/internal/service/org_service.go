package service

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"regexp"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository/orgpath"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// OrgService 处理组织树业务逻辑。
// UnitOfWork 是组织写的审计事务 seam；生产由 uow.Store 满足，
// 纯内存测试由同包的 adapter 满足。两种调用方跨同一个接口。
type UnitOfWork interface {
	Execute(ctx context.Context, req uow.Request,
		fn func(context.Context) (json.RawMessage, error)) (uow.Result, error)
}

type OrgService struct {
	repo   repository.OrgRepository
	unit   UnitOfWork
	scopes ScopeResolver
}

func NewOrgService(repo repository.OrgRepository, unit UnitOfWork, scopes ScopeResolver) *OrgService {
	if unit == nil {
		panic("service: organization unit of work is required")
	}
	// 缺少权威范围时不能降级成「放行」：Move 的目标位置校验依赖它。
	if scopes == nil {
		panic("service: organization scope resolver is required")
	}
	return &OrgService{repo: repo, unit: unit, scopes: scopes}
}

// orgCodePattern 与 console-web 的 org-code.ts 保持一致：
// 1–64 位小写字母/数字/`-`/`_`，且以字母或数字开头。
var orgCodePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// orgDepthLimitError 是组织深度超限的唯一错误语义；创建与移动共用同一上限。
func orgDepthLimitError() *response.APIError {
	return response.NewAPIError(response.CodeOrgDepthLimit, "org depth limit exceeded", map[string]int{
		"max": repository.MaxOrgDepth,
	})
}

// Create 创建组织。ParentID 为空表示创建根组织。
func (s *OrgService) create(ctx context.Context, input OrgCreateInput) (*domain.Org, error) {
	code := strings.TrimSpace(input.Code)
	name := strings.TrimSpace(input.Name)
	if code == "" || name == "" {
		return nil, response.NewAPIError(response.CodeValidation, "code and name are required", nil)
	}
	if !orgCodePattern.MatchString(code) {
		return nil, response.NewAPIError(response.CodeValidation,
			"org code must be 1-64 lowercase letters, digits, '-' or '_', starting with a letter or digit", nil)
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
			return nil, orgDepthLimitError()
		}
	}

	now := time.Now().UTC()
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	org := &domain.Org{
		ID:        orgpath.LastID(path),
		TenantID:  tenantID,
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
func (s *OrgService) move(ctx context.Context, id, newParentID string) (*domain.Org, error) {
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
	height, err := s.subtreeHeight(ctx, org)
	if err != nil {
		return nil, err
	}
	// 深度上限约束整棵子树：只检查被移动节点自身会把后代推到 MaxOrgDepth 之外。
	if orgpath.Depth(newPath)+height > repository.MaxOrgDepth {
		return nil, orgDepthLimitError()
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

// subtreeHeight 返回组织自身子树的最大相对深度（叶子为 0）。
func (s *OrgService) subtreeHeight(ctx context.Context, org *domain.Org) (int, error) {
	descendants, err := s.repo.ListDescendants(ctx, org.Path)
	if err != nil {
		return 0, err
	}
	base := orgpath.Depth(org.Path)
	height := 0
	for i := range descendants {
		if d := orgpath.Depth(descendants[i].Path) - base; d > height {
			height = d
		}
	}
	return height, nil
}

// authorizeMove 校验 Move 目标位置的管理范围（ADMIN-16）。
//
// 授权中间件只按路径里的来源组织（:id）判定 org:update，目标位置从未被校验：
// 组织级管理员可以借此把组织移到范围之外的父节点下，或移到根节点脱离组织范围。
// 因此移动到根节点要求租户级范围；移动到新父节点要求调用方在目标父节点上同样
// 持有该权限坐标。校验先于目标父节点存在性查询，避免把范围外组织当成存在性探针。
func (s *OrgService) authorizeMove(ctx context.Context, newParentID string) error {
	scope, err := resolveRouteScope(ctx, s.scopes, "moveOrg")
	if err != nil {
		return err
	}
	if newParentID == "" {
		if !scope.TenantWide {
			return forbidden("moving an org to the tenant root requires tenant-level authority")
		}
		return nil
	}
	if !scope.Allows(newParentID) {
		return forbidden("destination org is outside authorized scope")
	}
	return nil
}

// Delete 删除组织，约束：不能有子组织，也不能有直接用户。
//
// 计数与删除在同一个事务内提交：分开执行时，计数通过之后并发创建的子组织或
// 成员仍会让删除落地，留下「删掉的组织其实非空」的历史（ADMIN-19）。
func (s *OrgService) Delete(ctx context.Context, id string) error {
	_, err := s.unit.Execute(ctx,
		uow.Request{Action: "org.delete", Affected: []string{id}, Policy: true},
		func(ctx context.Context) (json.RawMessage, error) {
			if err := s.delete(ctx, id); err != nil {
				return nil, err
			}
			return nil, nil
		})
	return err
}

func (s *OrgService) delete(ctx context.Context, id string) error {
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

func (s *OrgService) List(ctx context.Context, q string, offset, limit int) ([]domain.Org, error) {
	page, err := NormalizePagination(offset, limit, PageMax)
	if err != nil {
		return nil, err
	}
	return s.repo.ListByTenant(ctx, q, page.Offset, page.Limit)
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

// GetMFAPolicy 读取组织级 MFA 加强策略。空列按默认基线返回。
func (s *OrgService) GetMFAPolicy(ctx context.Context, id string) (domain.OrgMFAPolicy, error) {
	org, err := s.Get(ctx, id)
	if err != nil {
		return domain.OrgMFAPolicy{}, err
	}
	policy, err := domain.ParseOrgMFAPolicy(org.MFAPolicy)
	if err != nil {
		return domain.OrgMFAPolicy{}, response.NewAPIError(response.CodeStateUnavailable, "org MFA policy is unreadable", nil)
	}
	return policy, nil
}

// UpdateMFAPolicy 全量替换组织级 MFA 策略；只加强、不继承父组织。
// 校验失败时原组织保持不变。
func (s *OrgService) UpdateMFAPolicy(ctx context.Context, id string, input domain.OrgMFAPolicy) (domain.OrgMFAPolicy, error) {
	policy := input.WithDefaults()
	if err := policy.Validate(); err != nil {
		return domain.OrgMFAPolicy{}, response.NewAPIError(response.CodeValidation, err.Error(), nil)
	}
	org, err := s.Get(ctx, id)
	if err != nil {
		return domain.OrgMFAPolicy{}, err
	}
	raw, err := policy.ToJSON()
	if err != nil {
		return domain.OrgMFAPolicy{}, err
	}
	org.MFAPolicy = raw
	org.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, org); err != nil {
		return domain.OrgMFAPolicy{}, err
	}
	return policy, nil
}

type OrgCreateInput struct {
	ParentID  string `json:"parent_id,omitempty"`
	Name      string `json:"name"`
	Code      string `json:"code"`
	SortOrder int    `json:"sort_order,omitempty"`
}

func (s *OrgService) Create(ctx context.Context, input OrgCreateInput) (*domain.Org, error) {
	fingerprint, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	result, err := s.unit.Execute(ctx, uow.Request{Action: "org.create", OperationID: uow.OperationID(ctx), Input: fingerprint, Policy: true}, func(ctx context.Context) (json.RawMessage, error) {
		org, err := s.create(ctx, input)
		if err != nil {
			return nil, err
		}
		return json.Marshal(org)
	})
	if errors.Is(err, uow.ErrOperationConflict) {
		return nil, response.NewAPIError(response.CodeConflict, "operation ID reused with different input", nil)
	}
	if err != nil {
		return nil, err
	}
	var org domain.Org
	if err := json.Unmarshal(result.Value, &org); err != nil {
		return nil, err
	}
	return &org, nil
}

func (s *OrgService) Move(ctx context.Context, id, newParentID string) (*domain.Org, error) {
	// 目标位置授权必须先于事务与任何读：范围外目标一律 403，不泄露是否存在。
	if err := s.authorizeMove(ctx, newParentID); err != nil {
		return nil, err
	}
	input, err := json.Marshal([]string{id, newParentID})
	if err != nil {
		return nil, err
	}
	result, err := s.unit.Execute(ctx, uow.Request{Action: "org.move", OperationID: uow.OperationID(ctx), Input: input, Policy: true}, func(ctx context.Context) (json.RawMessage, error) {
		org, err := s.move(ctx, id, newParentID)
		if err != nil {
			return nil, err
		}
		return json.Marshal(org)
	})
	if errors.Is(err, uow.ErrOperationConflict) {
		return nil, response.NewAPIError(response.CodeConflict, "operation ID reused with different input", nil)
	}
	if err != nil {
		return nil, err
	}
	var org domain.Org
	if err := json.Unmarshal(result.Value, &org); err != nil {
		return nil, err
	}
	return &org, nil
}
