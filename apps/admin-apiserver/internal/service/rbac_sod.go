package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/sod"
	iamrbac "github.com/iam-platform/iam/packages/go/rbac"
	"gorm.io/gorm"
)

// enforceSOD 在写侧阻止用户在同一授权作用域内同时持有互斥角色。
//
// 判定与运行时 CheckInOrg / ScopeForPolicy 共用 rbac.BindingConflict：角色继承
// 祖先展开、组织作用域重叠（租户级绑定覆盖所有作用域，组织级绑定按本组织与
// Inherit 子树生效）和互斥规则解释都只有一套，写侧不会因为汇总所有组织或只
// 看直接绑定而拒绝合法绑定或放过真实冲突。运行时快照仍会独立判定，防止历史
// 数据或并发写入绕过这一层。
func (s *RBACAdminService) enforceSOD(ctx context.Context, tenantID, userID, roleID, orgID string, inherit bool) error {
	rows, err := s.repo.ListRoleExclusions(ctx, tenantID)
	if err != nil || len(rows) == 0 {
		return err
	}
	for _, row := range rows {
		if _, err := sod.Normalize(row.RoleAID, row.RoleBID); err != nil {
			return errValidation("stored role exclusion is invalid")
		}
	}
	bindings, err := s.repo.ListBindings(ctx, userID, datascope.Scope{TenantWide: true})
	if err != nil {
		return err
	}

	nodes := map[string]iamrbac.RoleNode{}
	codes := map[string]string{}
	ids := map[string]string{}
	// loadChain 沿 ParentID 展开兼容祖先需要的角色节点。首个角色缺失返回
	// false（调用方据此跳过失效绑定或报错）；父角色缺失则停止展开，与运行时
	// RoleHierarchy 对缺行父指针的处理一致。
	loadChain := func(id string) (bool, error) {
		first := true
		for id != "" {
			if _, ok := nodes[id]; ok {
				return true, nil
			}
			role, err := s.repo.GetRole(ctx, id)
			if err != nil {
				if errors.Is(err, repository.ErrNotFound) || errors.Is(err, gorm.ErrRecordNotFound) {
					return !first, nil
				}
				return false, err
			}
			if role.TenantID != tenantID {
				return false, repository.ErrTenantMismatch
			}
			nodes[role.ID] = iamrbac.RoleNode{
				ID: role.ID, Code: role.Code, ParentID: role.ParentID,
				ScopeType: role.ScopeType, OrgID: role.OrgID,
			}
			codes[role.ID] = role.Code
			ids[role.Code] = role.ID
			first = false
			id = role.ParentID
		}
		return true, nil
	}
	roleCode := func(id string) (string, bool, error) {
		ok, err := loadChain(id)
		if err != nil {
			return "", false, err
		}
		if !ok {
			return "", false, nil
		}
		code, found := codes[id]
		return code, found, nil
	}

	newCode, ok, err := roleCode(roleID)
	if err != nil {
		return err
	}
	if !ok {
		return mapNotFound(repository.ErrNotFound, "role not found")
	}

	exclusions := make([]iamrbac.RoleExclusion, 0, len(rows))
	for _, row := range rows {
		a, okA, err := roleCode(row.RoleAID)
		if err != nil {
			return err
		}
		b, okB, err := roleCode(row.RoleBID)
		if err != nil {
			return err
		}
		if !okA || !okB {
			// 角色缺失是可信数据损坏：静默丢掉规则会让写侧 SoD 失效。
			return fmt.Errorf("role exclusion %s references missing role", row.ID)
		}
		if a > b {
			a, b = b, a
		}
		exclusions = append(exclusions, iamrbac.RoleExclusion{TenantID: tenantID, RoleA: a, RoleB: b})
	}

	viewBindings := make([]iamrbac.RoleBinding, 0, len(bindings))
	orgIDs := map[string]bool{}
	if orgID != "" {
		orgIDs[orgID] = true
	}
	for _, binding := range bindings {
		if binding.TenantID != tenantID {
			continue
		}
		code, ok, err := roleCode(binding.RoleID)
		if err != nil {
			return err
		}
		if !ok {
			// 与运行时快照一致：指向已删除角色的绑定不进入有效策略。
			continue
		}
		viewBindings = append(viewBindings, iamrbac.RoleBinding{
			TenantID: binding.TenantID, Subject: binding.UserID, Role: code,
			OrgID: binding.OrgID, Inherit: binding.Inherit, ExpiresAt: binding.ExpiresAt,
		})
		if binding.OrgID != "" {
			orgIDs[binding.OrgID] = true
		}
	}

	paths := map[string]string{}
	for id := range orgIDs {
		org, err := s.orgs.GetByID(ctx, id)
		if err != nil {
			if errors.Is(err, repository.ErrNotFound) || errors.Is(err, gorm.ErrRecordNotFound) {
				continue
			}
			return err
		}
		if org.TenantID != tenantID || org.Path == "" {
			continue
		}
		paths[id] = org.Path
	}

	nodeList := make([]iamrbac.RoleNode, 0, len(nodes))
	for _, node := range nodes {
		nodeList = append(nodeList, node)
	}
	view := iamrbac.PolicyView{
		Bindings:      viewBindings,
		OrgPaths:      paths,
		RoleHierarchy: iamrbac.NewRoleHierarchy(nodeList),
		Exclusions:    exclusions,
	}
	conflict, hit := iamrbac.BindingConflict(view, tenantID, userID, newCode, orgID, inherit)
	if !hit {
		return nil
	}
	roleA, roleB := ids[conflict.RoleA], ids[conflict.RoleB]
	if roleA == "" {
		roleA = conflict.RoleA
	}
	if roleB == "" {
		roleB = conflict.RoleB
	}
	return response.NewAPIError(response.CodeConflict, "mutually exclusive roles", map[string]any{
		"role_a": roleA, "role_b": roleB,
	})
}
