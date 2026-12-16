package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// 角色 / 权限点 / 用户-角色绑定 / 角色-权限关联的管理端点。
// 每次写操作成功后由 service 触发 policy_version 递增 + MQ 失效——
// 这是 RBAC 策略"版本对账有效"的真实触发源（此前只能改 seed 重启）。

func (r *Router) requireRBACAdmin(c *gin.Context) bool {
	if r.rbacAdminSvc == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "RBAC admin service not configured", nil))
		return false
	}
	return true
}

func (r *Router) rbacContext(c *gin.Context) bool {
	if !r.requireRBACAdmin(c) {
		return false
	}
	if _, err := r.tenantContext(c.Request); err != nil {
		response.Fail(c.Writer, err)
		return false
	}
	return true
}

// --- Roles ---

func (r *Router) createRole(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	var in service.RoleInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	role, err := r.rbacAdminSvc.CreateRole(ctx, in)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.Created(c.Writer, role)
}

func (r *Router) listRoles(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	offset, limit, err := parsePage(c.Request, service.PageDefaultABAC, service.PageMax)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	q, err := parseSearch(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	roles, total, err := r.rbacAdminSvc.ListRoles(ctx, q, offset, limit, c.Query("org_id"))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	items := make([]roleListItem, 0, len(roles))
	for _, role := range roles {
		ids := role.PermissionIDs
		if ids == nil {
			ids = []string{}
		}
		items = append(items, roleListItem{Role: role, PermissionIDs: ids})
	}
	response.OK(c.Writer, map[string]any{"items": items, "total": total, "offset": offset, "limit": limit})
}

// roleListItem keeps the role fields unchanged while always exposing the
// embedded permission-ID set so the console can render role rows without an
// N+1 fan-out to GET /roles/:id/permissions.
type roleListItem struct {
	domain.Role
	PermissionIDs []string `json:"permission_ids"`
}

func (r *Router) updateRole(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	var in service.RoleInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	role, err := r.rbacAdminSvc.UpdateRole(ctx, c.Param("id"), in)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, role)
}

func (r *Router) deleteRole(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	if err := r.rbacAdminSvc.DeleteRole(ctx, c.Param("id")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// --- Permissions ---

func (r *Router) createPermission(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	var in service.PermissionInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	p, err := r.rbacAdminSvc.CreatePermission(ctx, in)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.Created(c.Writer, p)
}

func (r *Router) listPermissions(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	offset, limit, err := parsePage(c.Request, service.PageDefaultABAC, service.PageMax)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	q, err := parseSearch(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	list, total, err := r.rbacAdminSvc.ListPermissions(ctx, q, offset, limit)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"items": list, "total": total, "offset": offset, "limit": limit})
}

func (r *Router) deletePermission(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	if err := r.rbacAdminSvc.DeletePermission(ctx, c.Param("id")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// --- Bindings ---

func (r *Router) createBinding(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	var in service.BindingInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	b, err := r.rbacAdminSvc.CreateBinding(ctx, in)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.Created(c.Writer, b)
}

func (r *Router) listBindings(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	offset, limit, err := parsePage(c.Request, service.PageDefaultABAC, service.PageMax)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	q, err := parseSearch(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	list, total, err := r.rbacAdminSvc.ListBindingsPage(ctx, c.Query("user_id"), c.Query("role_id"), q, offset, limit)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"items": list, "total": total, "offset": offset, "limit": limit})
}

func (r *Router) deleteBinding(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	if err := r.rbacAdminSvc.DeleteBinding(ctx, c.Param("id")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// --- Role exclusions (SoD) ---

func (r *Router) createRoleExclusion(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	var in struct {
		RoleAID string `json:"role_a_id"`
		RoleBID string `json:"role_b_id"`
	}
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	row, err := r.rbacAdminSvc.CreateRoleExclusion(ctx, in.RoleAID, in.RoleBID)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.Created(c.Writer, row)
}

func (r *Router) listRoleExclusions(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	rows, err := r.rbacAdminSvc.ListRoleExclusions(ctx)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"items": rows})
}

func (r *Router) deleteRoleExclusion(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	if err := r.rbacAdminSvc.DeleteRoleExclusion(ctx, c.Param("id")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// --- Controlled delegation catalog (D2) ---

func (r *Router) publishDelegation(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	var in service.DelegationInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	entry, err := r.rbacAdminSvc.PublishDelegation(ctx, in)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.Created(c.Writer, entry)
}

func (r *Router) listDelegations(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	entries, err := r.rbacAdminSvc.ListDelegations(ctx)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"items": entries})
}

func (r *Router) revokeDelegation(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	if err := r.rbacAdminSvc.RevokeDelegation(ctx, c.Param("id")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.NoContent(c.Writer)
}

// --- Role-Permission grant/revoke ---

func (r *Router) setRolePermissions(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	var in service.RolePermissionsInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	result, err := r.rbacAdminSvc.SetRolePermissions(ctx, c.Param("id"), in)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, result)
}

func (r *Router) grantPermission(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	var in struct {
		PermissionID string `json:"permission_id"`
	}
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if in.PermissionID == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "permission_id is required", nil))
		return
	}
	if err := r.rbacAdminSvc.GrantPermission(ctx, c.Param("id"), in.PermissionID); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (r *Router) revokePermission(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	if err := r.rbacAdminSvc.RevokePermission(ctx, c.Param("id"), c.Param("permission_id")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (r *Router) listRolePermissions(c *gin.Context) {
	if !r.rbacContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	list, err := r.rbacAdminSvc.ListRolePermissions(ctx, c.Param("id"))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"items": list})
}
