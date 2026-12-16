// Package apppermission 提供应用自助的权限点注册端点。
//
// 它与管理面分开的原因：调用方是应用自身（client_credentials token），
// 不是租户管理员的会话。管理面中间件按路由声明做 RBAC 判定，而这里
// 鉴权的依据是「token 的 client_id 是否等于路径里的应用」——两套语义
// 不能塞进同一个中间件，否则任一方的失败模式都会污染另一方。
package apppermission

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

// Authorizer 是本模块需要的两个 auth-service RPC：验签解析身份，以及
// 租户管理员代注册时的管理面权限判定。
type Authorizer interface {
	ValidateToken(ctx context.Context, in *authpb.ValidateTokenRequest, opts ...grpc.CallOption) (*authpb.ValidateTokenResponse, error)
	Authorize(ctx context.Context, in *authpb.AuthorizeRequest, opts ...grpc.CallOption) (*authpb.AuthorizeResponse, error)
}

// AppReader 是应用注册信息的最小读取面。
type AppReader interface {
	GetByID(ctx context.Context, id string) (*domain.App, error)
}

// Router 是应用自助面。它不经过管理面鉴权中间件，鉴权在 handler 内完成。
type Router struct {
	engine *gin.Engine
	auth   Authorizer
	apps   AppReader
	points *service.AppPermissionService
}

// NewRouter 构造自助面；任一依赖缺失都是装配错误。
func NewRouter(auth Authorizer, apps AppReader, points *service.AppPermissionService) *Router {
	if auth == nil || apps == nil || points == nil {
		panic("apppermission: incomplete dependencies")
	}
	r := &Router{engine: gin.New(), auth: auth, apps: apps, points: points}
	r.engine.Use(gin.Recovery())
	r.engine.PUT("/api/v1/apps/:appID/permission-points", r.setPermissionPoints)
	return r
}

func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.engine.ServeHTTP(w, req)
}

// setPermissionPoints 全量替换一个应用的权限点清单。
//
// 授权边界（关键）：
//  1. 应用 token 的 client_id 必须等于路径 appID 对应应用的 client_id；
//     不匹配返回 403 而不是 404——404 会让应用枚举其他应用是否存在。
//  2. 租户管理员 token 可代注册，走管理面 app:update 判定（运维兜底）。
//  3. 注册成功不等于任何主体获得该权限：授权仍只由角色绑定决定。
func (r *Router) setPermissionPoints(c *gin.Context) {
	appID := strings.TrimSpace(c.Param("appID"))
	tenantID := strings.TrimSpace(c.GetHeader("X-Tenant-ID"))
	token := bearerToken(c.GetHeader("Authorization"))
	if token == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeUnauthorized, "authorization token is required", nil))
		return
	}
	if tenantID == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeTenantMissing, "X-Tenant-ID is required", nil))
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
	defer cancel()
	ctx = domain.WithTenant(ctx, tenantID)

	identity, err := r.auth.ValidateToken(ctx, &authpb.ValidateTokenRequest{Token: token, TenantId: tenantID})
	if err != nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "token validation unavailable", nil))
		return
	}
	if identity == nil || !identity.GetValid() || identity.GetUserId() == "" || identity.GetTenantId() != tenantID {
		code := response.CodeUnauthorized
		if identity != nil && identity.GetErrorCode() == "STATE_UNAVAILABLE" {
			code = response.CodeStateUnavailable
		}
		response.Fail(c.Writer, response.NewAPIError(code, "token is not valid", nil))
		return
	}
	ctx = domain.WithUser(ctx, identity.GetUserId())

	var app *domain.App
	if identity.GetActorType() == "service" {
		// 应用只能改自己的目录：client_id 不匹配一律 403，且不透露应用是否存在。
		var err error
		app, err = r.apps.GetByID(ctx, appID)
		if err != nil || app == nil || app.ClientID == "" || app.ClientID != identity.GetClientId() {
			response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden,
				"caller is not the target application", nil))
			return
		}
	} else {
		// 管理面代注册：复用管理面既有权限点，不新造一套判定。
		// 先判定权限再查询应用：无权限调用方不能通过 404/403 差异枚举应用是否存在。
		decision, err := r.auth.Authorize(ctx, &authpb.AuthorizeRequest{
			Token: token, TenantId: tenantID, Resource: "/api/v1/apps/:id",
			Action: "update", PermissionResource: "app:update", PermissionAction: "update",
		})
		if err != nil {
			response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "authorization unavailable", nil))
			return
		}
		if decision != nil && decision.GetErrorCode() == response.CodeStateUnavailable {
			response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "authorization unavailable",
				map[string]any{"error_code": decision.GetErrorCode()}))
			return
		}
		if decision == nil || !decision.GetAllowed() || decision.GetErrorCode() != "" {
			response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden, "permission denied", nil))
			return
		}
		app, err = r.apps.GetByID(ctx, appID)
		if err != nil && !errors.Is(err, repository.ErrNotFound) {
			response.Fail(c.Writer, err)
			return
		}
		if app == nil {
			response.Fail(c.Writer, response.NewAPIError(response.CodeNotFound, "app not found", nil))
			return
		}
	}

	c.Request.Body = httpmiddleware.LimitBody(c.Request.Body)
	var manifest service.AppPermissionManifest
	if err := c.ShouldBindJSON(&manifest); err != nil {
		if httpmiddleware.IsBodyTooLarge(err) {
			response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "request body too large", nil))
			return
		}
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "invalid manifest body", nil))
		return
	}
	result, err := r.points.Apply(ctx, app.ID, manifest)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

func bearerToken(header string) string {
	const prefix = "Bearer "
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(header[len(prefix):])
}
