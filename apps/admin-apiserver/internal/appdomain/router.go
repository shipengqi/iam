// Package appdomain 提供应用自助的域名验证端点。
//
// 与权限点自助面一样，调用方可以是应用自身（client_credentials token），
// 也可以是持有 app:update 的租户管理员；两条语义不混入管理面中间件。
package appdomain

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
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

// Authorizer 验签解析身份，并在管理员代操作时做管理面权限判定。
type Authorizer interface {
	ValidateToken(ctx context.Context, in *authpb.ValidateTokenRequest, opts ...grpc.CallOption) (*authpb.ValidateTokenResponse, error)
	Authorize(ctx context.Context, in *authpb.AuthorizeRequest, opts ...grpc.CallOption) (*authpb.AuthorizeResponse, error)
}

// AppReader 是应用注册信息的最小读取面。
type AppReader interface {
	GetByID(ctx context.Context, id string) (*domain.App, error)
}

// Router 是域名验证自助面；鉴权在 handler 内完成。
type Router struct {
	engine  *gin.Engine
	auth    Authorizer
	apps    AppReader
	domains *service.AppDomainService
}

func NewRouter(auth Authorizer, apps AppReader, domains *service.AppDomainService) *Router {
	if auth == nil || apps == nil || domains == nil {
		panic("appdomain: incomplete dependencies")
	}
	r := &Router{engine: gin.New(), auth: auth, apps: apps, domains: domains}
	r.engine.Use(gin.Recovery())
	r.engine.POST("/api/v1/apps/:appID/domains/:domain/verify", r.startVerification)
	r.engine.GET("/api/v1/apps/:appID/domains/:domain/verify-status", r.verificationStatus)
	return r
}

func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) { r.engine.ServeHTTP(w, req) }

// authorizeCaller 返回已绑定租户与用户的 context；service actor 只能是目标应用自身。
func (r *Router) authorizeCaller(c *gin.Context, appID string) (context.Context, context.CancelFunc, string, bool) {
	tenantID := strings.TrimSpace(c.GetHeader("X-Tenant-ID"))
	token := bearerToken(c.GetHeader("Authorization"))
	if tenantID == "" || token == "" {
		code := response.CodeUnauthorized
		if tenantID == "" {
			code = response.CodeTenantMissing
		}
		response.Fail(c.Writer, response.NewAPIError(code, "tenant header and bearer token are required", nil))
		return nil, nil, "", false
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
	released := false
	defer func() {
		if !released {
			cancel()
		}
	}()
	ctx = domain.WithTenant(ctx, tenantID)
	identity, err := r.auth.ValidateToken(ctx, &authpb.ValidateTokenRequest{Token: token, TenantId: tenantID})
	if err != nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "token validation unavailable", nil))
		return nil, nil, "", false
	}
	if identity == nil || !identity.GetValid() || identity.GetUserId() == "" || identity.GetTenantId() != tenantID {
		code := response.CodeUnauthorized
		if identity != nil && identity.GetErrorCode() == "STATE_UNAVAILABLE" {
			code = response.CodeStateUnavailable
		}
		response.Fail(c.Writer, response.NewAPIError(code, "token is not valid", nil))
		return nil, nil, "", false
	}
	app, err := r.apps.GetByID(ctx, appID)
	if identity.GetActorType() == "service" {
		if err != nil || app == nil || app.ClientID == "" || app.ClientID != identity.GetClientId() {
			response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden, "caller is not the target application", nil))
			return nil, nil, "", false
		}
	} else {
		if err != nil && !errors.Is(err, repository.ErrNotFound) {
			response.Fail(c.Writer, err)
			return nil, nil, "", false
		}
		if app == nil {
			response.Fail(c.Writer, response.NewAPIError(response.CodeNotFound, "app not found", nil))
			return nil, nil, "", false
		}
		decision, err := r.auth.Authorize(ctx, &authpb.AuthorizeRequest{
			Token: token, TenantId: tenantID, Resource: "/api/v1/apps/:id",
			Action: "update", PermissionResource: "app:update", PermissionAction: "update",
		})
		if err != nil {
			response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "authorization unavailable", nil))
			return nil, nil, "", false
		}
		if decision == nil || !decision.GetAllowed() || decision.GetErrorCode() != "" {
			response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden, "permission denied", nil))
			return nil, nil, "", false
		}
	}
	authorized := domain.WithUser(ctx, identity.GetUserId())
	released = true
	return authorized, cancel, token, true
}

func (r *Router) startVerification(c *gin.Context) {
	appID := strings.TrimSpace(c.Param("appID"))
	name := strings.TrimSpace(c.Param("domain"))
	ctx, cancel, _, ok := r.authorizeCaller(c, appID)
	if !ok {
		return
	}
	defer cancel()
	result, err := r.domains.Start(ctx, appID, name)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	// 202 后由 IAM 主动拉取；后台任务不继承请求 timeout，也不把失败伪装成成功。
	bgCtx, cancel := context.WithTimeout(domain.WithTenant(context.WithoutCancel(ctx), tenantOf(ctx)), 10*time.Second)
	go func() {
		defer cancel()
		if _, err := r.domains.Complete(bgCtx, appID, name); err != nil {
			_ = err
		}
	}()
	c.JSON(http.StatusAccepted, result)
}

func (r *Router) verificationStatus(c *gin.Context) {
	appID := strings.TrimSpace(c.Param("appID"))
	name := strings.TrimSpace(c.Param("domain"))
	ctx, cancel, _, ok := r.authorizeCaller(c, appID)
	if !ok {
		return
	}
	defer cancel()
	result, err := r.domains.Status(ctx, appID, name)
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

func tenantOf(ctx context.Context) string {
	tenantID, _ := domain.TenantIDFromContext(ctx)
	return tenantID
}
