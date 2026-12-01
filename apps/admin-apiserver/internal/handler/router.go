// Package handler 提供管理面 HTTP 端点。
package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	adminauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	fedbinding "github.com/iam-platform/iam/packages/go/platform/federation"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/uow"
)

// Router 注册所有管理端点。
type Router struct {
	engine           *gin.Engine
	tenantSvc        *service.TenantService
	orgSvc           *service.OrgService
	userSvc          *service.UserService
	abacSvc          *service.ABACService
	idpSvc           *service.IdPService
	scimTokenSvc     *service.SCIMTokenService
	idpRepo          repository.IdentityProviderRepository
	tokenRepo        repository.SCIMTokenRepository
	abacRepo         repository.ABACPolicyRepository
	rbacAdminSvc     *service.RBACAdminService
	rbacAdminRepo    repository.RBACRepository
	analyticsSvc     *service.AnalyticsService
	identityMappings identityMappingWriter
	memberSvc        *service.MemberService
	appSvc           *service.AppService
}

// identityMappingWriter 由平台 federation.BindingStore 实现；
// 路由级 RBAC/ABAC 决定是否允许调用，仓储只信任已验证的 actorID。
type identityMappingWriter interface {
	Prebind(ctx context.Context, tenantID, actorID, userID string, src fedbinding.Source, ident *domain.FederatedIdentity) error
}

// RouterOption 可选注入鉴权；未注入时保持测试/本地直连行为。
type RouterOption func(*Router)

// WithAuth 启用 gRPC 认证 + 鉴权中间件（单跳 Authorize）。
func WithAuth(client adminauth.AuthorizeClient) RouterOption {
	return func(r *Router) {
		if client != nil {
			r.engine.Use(adminauth.New(client).Handler())
		}
	}
}

// WithRBAC 启用组织维度授权；需在 WithAuth 之后注入，依赖其写入的用户/角色上下文。
func WithRBAC(checker adminauth.PermissionChecker) RouterOption {
	return func(r *Router) {
		if checker != nil {
			r.engine.Use(adminauth.RequireOrgPermission(checker))
		}
	}
}

// WithABAC 启用属性策略授权并提供 /api/v1/abac-policies 管理端点。
// checker 负责所有租户级请求的 CheckWithAttributes 判定：生产传 GRPCAuthorizer
// （委托 auth-service 集中鉴权），单测可传本地 rbac.Enforcer 作替身。
// repo 仅供管理端点 CRUD 使用，不参与请求判定。
func WithABAC(repo repository.ABACPolicyRepository, checker adminauth.AttributeChecker) RouterOption {
	return func(r *Router) {
		r.abacRepo = repo
		if checker != nil {
			r.engine.Use(adminauth.RequireABACPermission(checker))
		}
	}
}

// WithIdentityMappings 注入受控身份映射写入端（ADR-0010）。
func WithIdentityMappings(writer identityMappingWriter) RouterOption {
	return func(r *Router) { r.identityMappings = writer }
}

// WithRBACAdmin 注入角色/权限管理端点（写后触发 policy_version 递增）。
func WithRBACAdmin(svc *service.RBACAdminService, repo repository.RBACRepository) RouterOption {
	return func(r *Router) { r.rbacAdminSvc = svc; r.rbacAdminRepo = repo }
}

// WithMembers 启用基于权威数据范围的成员查询与范围内成员状态操作。
func WithMembers(svc *service.MemberService) RouterOption {
	return func(r *Router) { r.memberSvc = svc }
}

// WithAnalytics 启用租户运营概览端点。
func WithAnalytics(svc *service.AnalyticsService) RouterOption {
	return func(r *Router) { r.analyticsSvc = svc }
}

// WithApps 启用运行时 OIDC 客户端登记/激活端点。
func WithApps(svc *service.AppService) RouterOption {
	return func(r *Router) { r.appSvc = svc }
}

func NewRouter(tenantSvc *service.TenantService, orgSvc *service.OrgService, userSvc *service.UserService, opts ...RouterOption) *Router {
	r := &Router{
		engine:    gin.New(),
		tenantSvc: tenantSvc,
		orgSvc:    orgSvc,
		userSvc:   userSvc,
	}
	r.engine.Use(gin.Recovery())
	for _, opt := range opts {
		opt(r)
	}
	// 写端点的 service 边界在仓储注入完成后统一装配，handler 只依赖 service。
	if r.abacRepo != nil {
		r.abacSvc = service.NewABACService(r.abacRepo)
	}
	if r.idpRepo != nil {
		r.idpSvc = service.NewIdPService(r.idpRepo)
	}
	if r.tokenRepo != nil && r.userSvc != nil {
		r.scimTokenSvc = service.NewSCIMTokenService(r.tokenRepo, r.userSvc)
	}
	r.engine.Use(func(c *gin.Context) {
		id := c.GetHeader("Idempotency-Key")
		if len(id) > 256 {
			response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "Idempotency-Key is too long", nil))
			c.Abort()
			return
		}
		c.Request = c.Request.WithContext(uow.WithOperationID(c.Request.Context(), id))
		c.Next()
	})
	r.register()
	return r
}

// Engine 暴露底层 gin.Engine，便于测试注入前置上下文中间件。
func (r *Router) Engine() *gin.Engine { return r.engine }

// ServeHTTP 委托给 gin.Engine，保持 http.Handler 契约（测试可直接用 httptest）。
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.engine.ServeHTTP(w, req)
}

func (r *Router) register() {
	// 租户管理（平台级，不经过租户过滤）
	r.engine.POST("/api/v1/tenants", r.createTenant)
	r.engine.GET("/api/v1/tenants", r.listTenants)
	r.engine.GET("/api/v1/tenants/:id", r.getTenant)
	r.engine.PATCH("/api/v1/tenants/:id", r.updateTenant)
	r.engine.DELETE("/api/v1/tenants/:id", r.deleteTenant)
	r.engine.GET("/api/v1/tenants/:id/config", r.getTenantConfig)
	r.engine.PUT("/api/v1/tenants/:id/config", r.updateTenantConfig)

	// 组织管理（租户级，必须携带 X-Tenant-ID 头）
	scoped := r.engine.Group("", tenantMiddleware(r))
	scoped.POST("/api/v1/orgs", r.createOrg)
	scoped.GET("/api/v1/orgs", r.listOrgs)
	scoped.GET("/api/v1/orgs/:id", r.getOrg)
	scoped.PATCH("/api/v1/orgs/:id/move", r.moveOrg)
	scoped.GET("/api/v1/orgs/:id/descendants", r.descendantsOrg)
	scoped.DELETE("/api/v1/orgs/:id", r.deleteOrg)

	// 用户管理（租户级）
	scoped.POST("/api/v1/users", r.createUser)
	scoped.GET("/api/v1/users", r.listUsers)
	scoped.GET("/api/v1/users/export", r.exportUsers)
	scoped.GET("/api/v1/users/:id", r.getUser)
	scoped.PATCH("/api/v1/orgs/:id/users/:membership_id/status", r.setMembershipStatus)
	scoped.PATCH("/api/v1/users/:id", r.updateUser)
	scoped.PATCH("/api/v1/users/:id/status", r.setUserStatus)
	scoped.POST("/api/v1/users/:id/unlock", r.unlockUser)
	// 管理员显式全局下线：Target=account，不靠传 UserID 隐式推断范围。
	scoped.POST("/api/v1/users/:id/logout-all", r.logoutAllUser)
	scoped.DELETE("/api/v1/users/:id", r.deleteUser)
	scoped.POST("/api/v1/users/:id/password", r.changeUserPassword)
	// 管理端重置：不验旧密码；与上面的自助改密是两条独立语义，不共用路径。
	scoped.POST("/api/v1/users/:id/reset-password", r.resetUserPassword)
	scoped.PATCH("/api/v1/users/:id/phone", r.bindUserPhone)
	scoped.PATCH("/api/v1/users/:id/email", r.bindUserEmail)
	scoped.PUT("/api/v1/users/:id/orgs", r.setUserOrgs)
	// 新增单个组织关系：租户级分配权限，保留其他关系且不隐式恢复暂停成员。
	scoped.POST("/api/v1/users/:id/memberships", r.addMembership)
	scoped.GET("/api/v1/users/:id/orgs", r.getUserOrgs)
	scoped.GET("/api/v1/orgs/:id/users", r.listOrgUsers)
	scoped.GET("/api/v1/orgs/:id/users/export", r.exportOrgUsers)

	// 外部 IdP 配置与 SCIM Token（租户级）
	scoped.POST("/api/v1/identity-providers", r.createIdP)
	scoped.GET("/api/v1/identity-providers", r.listIdPs)
	scoped.PUT("/api/v1/identity-providers/:key", r.updateIdP)
	scoped.DELETE("/api/v1/identity-providers/:key", r.deleteIdP)
	// 受控预置映射：权限由路由级 RBAC/ABAC 判定，邮箱不参与授权。
	scoped.POST("/api/v1/identity-mappings", r.createIdentityMapping)
	scoped.POST("/api/v1/scim-tokens", r.createSCIMToken)
	scoped.GET("/api/v1/scim-tokens", r.listSCIMTokens)
	scoped.DELETE("/api/v1/scim-tokens/:id", r.revokeSCIMToken)

	// 角色 / 权限点 / 绑定管理（租户级；写后递增 policy_version）
	scoped.POST("/api/v1/roles", r.createRole)
	scoped.GET("/api/v1/roles", r.listRoles)
	scoped.PATCH("/api/v1/roles/:id", r.updateRole)
	scoped.DELETE("/api/v1/roles/:id", r.deleteRole)
	scoped.POST("/api/v1/permissions", r.createPermission)
	scoped.GET("/api/v1/permissions", r.listPermissions)
	scoped.DELETE("/api/v1/permissions/:id", r.deletePermission)
	scoped.POST("/api/v1/role-bindings", r.createBinding)
	scoped.GET("/api/v1/role-bindings", r.listBindings)
	scoped.DELETE("/api/v1/role-bindings/:id", r.deleteBinding)
	// 受控目录：角色/完整范围的成对发布与撤回，给本人和他人使用同一校验。
	scoped.POST("/api/v1/role-delegations", r.publishDelegation)
	scoped.GET("/api/v1/role-delegations", r.listDelegations)
	scoped.DELETE("/api/v1/role-delegations/:id", r.revokeDelegation)
	scoped.POST("/api/v1/roles/:id/permissions", r.grantPermission)
	scoped.DELETE("/api/v1/roles/:id/permissions/:permission_id", r.revokePermission)
	scoped.GET("/api/v1/roles/:id/permissions", r.listRolePermissions)

	// 运行时 OIDC 客户端登记（租户级）；secret 只在创建/轮换时返回一次。
	scoped.POST("/api/v1/apps", r.createApp)
	scoped.GET("/api/v1/apps", r.listApps)
	scoped.GET("/api/v1/apps/:id", r.getApp)
	scoped.PATCH("/api/v1/apps/:id", r.updateApp)
	scoped.DELETE("/api/v1/apps/:id", r.deleteApp)
	scoped.POST("/api/v1/apps/:id/secret", r.rotateAppSecret)

	// ABAC 策略管理（租户级）
	scoped.POST("/api/v1/abac-policies", r.createABACPolicy)
	scoped.GET("/api/v1/abac-policies", r.listABACPolicies)
	scoped.GET("/api/v1/abac-policies/:id", r.getABACPolicy)
	scoped.PUT("/api/v1/abac-policies/:id", r.updateABACPolicy)
	scoped.DELETE("/api/v1/abac-policies/:id", r.deleteABACPolicy)

	// 运营分析（租户级）
	scoped.GET("/api/v1/analytics/overview", r.analyticsOverview)
}

// tenantContext 是管理面唯一的租户兜底入口：已认证上下文优先，
// 未启用鉴权时兼容 X-Tenant-ID 头。解析失败一律 fail-closed。
func (r *Router) tenantContext(req *http.Request) (context.Context, error) {
	if _, ok := domain.TenantIDFromContext(req.Context()); ok {
		return req.Context(), nil
	}
	tid := strings.TrimSpace(req.Header.Get("X-Tenant-ID"))
	if tid == "" {
		return nil, response.NewAPIError(response.CodeTenantMissing, "X-Tenant-ID header is required", nil)
	}
	ctx := domain.WithTenant(req.Context(), tid)
	if _, err := db.ResolveTenant(ctx); err != nil {
		// 无法确认可信租户时拒绝请求，不降级、不放行。
		return nil, response.NewAPIError(response.CodeStateUnavailable, "tenant context unavailable", nil)
	}
	return ctx, nil
}

// tenantMiddleware 把 tenantContext 的结果写回请求上下文，作为租户级路由的统一入口。
func tenantMiddleware(r *Router) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx, err := r.tenantContext(c.Request)
		if err != nil {
			response.Fail(c.Writer, err)
			c.Abort()
			return
		}
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return response.NewAPIError(response.CodeValidation, "invalid JSON body", map[string]string{
			"detail": err.Error(),
		})
	}
	return nil
}

func (r *Router) createTenant(c *gin.Context) {
	w, req := c.Writer, c.Request
	var in service.TenantCreateInput
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	t, err := r.tenantSvc.Create(req.Context(), in)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.Created(w, t)
}

func (r *Router) getTenant(c *gin.Context) {
	w, req := c.Writer, c.Request
	t, err := r.tenantSvc.Get(req.Context(), c.Param("id"))
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, t)
}

func (r *Router) listTenants(c *gin.Context) {
	w, req := c.Writer, c.Request
	offset, limit, err := parsePage(req, service.PageDefault, service.PageMaxTenant)
	if err != nil {
		response.Fail(w, err)
		return
	}
	list, err := r.tenantSvc.List(req.Context(), offset, limit)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, list)
}

func (r *Router) updateTenant(c *gin.Context) {
	w, req := c.Writer, c.Request
	var in service.TenantUpdateInput
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	t, err := r.tenantSvc.Update(req.Context(), c.Param("id"), in)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, t)
}

func (r *Router) deleteTenant(c *gin.Context) {
	w, req := c.Writer, c.Request
	if err := r.tenantSvc.Delete(req.Context(), c.Param("id")); err != nil {
		response.Fail(w, err)
		return
	}
	response.NoContent(w)
}

func (r *Router) getTenantConfig(c *gin.Context) {
	w, req := c.Writer, c.Request
	cfg, err := r.tenantSvc.GetConfig(req.Context(), c.Param("id"))
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, cfg)
}

func (r *Router) updateTenantConfig(c *gin.Context) {
	w, req := c.Writer, c.Request
	var cfg domain.TenantConfig
	if err := decodeJSON(req, &cfg); err != nil {
		response.Fail(w, err)
		return
	}
	updated, err := r.tenantSvc.UpdateConfig(req.Context(), c.Param("id"), cfg)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, updated)
}

func (r *Router) createOrg(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in service.OrgCreateInput
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	org, err := r.orgSvc.Create(ctx, in)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.Created(w, org)
}

func (r *Router) getOrg(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	org, err := r.orgSvc.Get(ctx, c.Param("id"))
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, org)
}

func (r *Router) listOrgs(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	offset, limit, err := parsePage(req, service.PageDefault, service.PageMax)
	if err != nil {
		response.Fail(w, err)
		return
	}
	list, err := r.orgSvc.List(ctx, offset, limit)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, list)
}

func (r *Router) moveOrg(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in struct {
		ParentID string `json:"parent_id,omitempty"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	org, err := r.orgSvc.Move(ctx, c.Param("id"), in.ParentID)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, org)
}

func (r *Router) descendantsOrg(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	list, err := r.orgSvc.Descendants(ctx, c.Param("id"))
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, list)
}

func (r *Router) deleteOrg(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	if err := r.orgSvc.Delete(ctx, c.Param("id")); err != nil {
		response.Fail(w, err)
		return
	}
	response.NoContent(w)
}

// --- 用户管理端点 ---

func (r *Router) createUser(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in service.UserCreateInput
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	u, err := r.userSvc.Create(ctx, in)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.Created(w, u)
}

func (r *Router) getUser(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	if r.memberSvc != nil {
		view, err := r.memberSvc.Get(ctx, c.FullPath(), "get", c.Param("id"))
		if err != nil {
			response.Fail(w, err)
			return
		}
		response.OK(w, view)
		return
	}
	u, err := r.userSvc.Get(ctx, c.Param("id"))
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, u)
}

func (r *Router) listUsers(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	offset, limit, err := parsePage(req, service.PageDefault, service.PageMax)
	if err != nil {
		response.Fail(w, err)
		return
	}
	if r.memberSvc != nil {
		page, err := r.memberSvc.List(ctx, c.FullPath(), "get", "", offset, limit)
		if err != nil {
			response.Fail(w, err)
			return
		}
		response.OK(w, page)
		return
	}
	list, err := r.userSvc.List(ctx, offset, limit)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, list)
}

func (r *Router) exportUsers(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	if r.memberSvc == nil {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "member scope is not configured", nil))
		return
	}
	items, err := r.memberSvc.Export(ctx, c.FullPath(), "get", "")
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]any{"items": items, "total": len(items)})
}

func (r *Router) updateUser(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in service.UserUpdateInput
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	u, err := r.userSvc.Update(ctx, c.Param("id"), in)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, u)
}

func (r *Router) setUserStatus(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in struct {
		Status string `json:"status"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	u, err := r.userSvc.SetStatus(ctx, c.Param("id"), in.Status)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, u)
}

func (r *Router) unlockUser(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	u, err := r.userSvc.Unlock(ctx, c.Param("id"))
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, u)
}

func (r *Router) deleteUser(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	if err := r.userSvc.Delete(ctx, c.Param("id")); err != nil {
		response.Fail(w, err)
		return
	}
	response.NoContent(w)
}

func (r *Router) changeUserPassword(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	if err := r.userSvc.ChangePassword(ctx, c.Param("id"), in.OldPassword, in.NewPassword); err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]string{"message": "password changed"})
}

// resetUserPassword 是管理通道改密：不校验旧密码，由 UserService.ResetPassword
// 统一执行密码策略、哈希、凭据撤销与审计事件；与 changeUserPassword 严格分离。
func (r *Router) resetUserPassword(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in struct {
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	if err := r.userSvc.ResetPassword(ctx, c.Param("id"), in.NewPassword); err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]string{"message": "password reset"})
}

func (r *Router) bindUserPhone(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in struct {
		Phone string `json:"phone"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	u, err := r.userSvc.BindPhone(ctx, c.Param("id"), in.Phone)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, u)
}

func (r *Router) bindUserEmail(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in struct {
		Email string `json:"email"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	u, err := r.userSvc.BindEmail(ctx, c.Param("id"), in.Email)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, u)
}

func (r *Router) setUserOrgs(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in struct {
		OrgIDs []string `json:"org_ids"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	bindings, err := r.userSvc.SetOrgs(ctx, c.Param("id"), in.OrgIDs)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, bindings)
}

func (r *Router) addMembership(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in struct {
		OrgID string `json:"org_id"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	bindings, err := r.userSvc.AddMembership(ctx, c.FullPath(), "post", c.Param("id"), in.OrgID)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, bindings)
}

func (r *Router) getUserOrgs(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	// 直接通过仓储查询，service 层无对应只读方法
	// 注：此处用 List 的副作用不适用，故在 service 增加 GetUserOrgs
	bindings, err := r.userSvc.GetUserOrgs(ctx, c.Param("id"))
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, bindings)
}

func (r *Router) listOrgUsers(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	offset, limit, err := parsePage(req, service.PageDefault, service.PageMax)
	if err != nil {
		response.Fail(w, err)
		return
	}
	if r.memberSvc != nil {
		page, err := r.memberSvc.List(ctx, c.FullPath(), "get", c.Param("id"), offset, limit)
		if err != nil {
			response.Fail(w, err)
			return
		}
		response.OK(w, page)
		return
	}
	list, err := r.userSvc.ListByOrg(ctx, c.Param("id"), offset, limit)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, list)
}

func (r *Router) exportOrgUsers(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	if r.memberSvc == nil {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "member scope is not configured", nil))
		return
	}
	items, err := r.memberSvc.Export(ctx, c.FullPath(), "get", c.Param("id"))
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]any{"items": items, "total": len(items)})
}

func (r *Router) setMembershipStatus(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	if r.memberSvc == nil {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "member scope is not configured", nil))
		return
	}
	var in struct {
		Status string `json:"status"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	if err := r.memberSvc.SetMembershipStatus(ctx, c.FullPath(), "patch", c.Param("membership_id"), in.Status); err != nil {
		response.Fail(w, err)
		return
	}
	response.NoContent(w)
}
