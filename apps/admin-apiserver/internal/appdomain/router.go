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
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

const (
	maxConcurrentVerifications = 8
	verificationTimeout        = 10 * time.Second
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

	bgCtx  context.Context
	cancel context.CancelFunc
	slots  chan struct{}
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func NewRouter(auth Authorizer, apps AppReader, domains *service.AppDomainService) *Router {
	if auth == nil || apps == nil || domains == nil {
		panic("appdomain: incomplete dependencies")
	}
	bgCtx, cancel := context.WithCancel(context.Background())
	r := &Router{
		engine: gin.New(), auth: auth, apps: apps, domains: domains,
		bgCtx: bgCtx, cancel: cancel, slots: make(chan struct{}, maxConcurrentVerifications),
	}
	r.engine.Use(gin.Recovery())
	r.engine.POST("/api/v1/apps/:appID/domains/:domain/verify", r.startVerification)
	r.engine.POST("/api/v1/apps/:appID/domains/:domain/verify/confirm", r.confirmVerification)
	r.engine.GET("/api/v1/apps/:appID/domains/:domain/verify-status", r.verificationStatus)
	return r
}

func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) { r.engine.ServeHTTP(w, req) }

// Shutdown 取消后台验证并等待已启动任务退出；与 HTTP server 的优雅关闭共用超时。
func (r *Router) Shutdown(ctx context.Context) error {
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		r.cancel()
	}
	r.mu.Unlock()
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// acquireSlot 非阻塞占用一个后台验证名额；满载或已关闭时拒绝而不是堆积 goroutine。
func (r *Router) acquireSlot() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	select {
	case r.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (r *Router) releaseSlot() { <-r.slots }

func (r *Router) launchVerification(appID, name, tenantID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer r.releaseSlot()
		bgCtx, cancel := context.WithTimeout(domain.WithTenant(r.bgCtx, tenantID), verificationTimeout)
		defer cancel()
		if _, err := r.domains.Complete(bgCtx, appID, name); err != nil {
			_ = err
		}
	}()
	return true
}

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
	if identity.GetActorType() == "service" {
		app, err := r.apps.GetByID(ctx, appID)
		if err != nil || app == nil || app.ClientID == "" || app.ClientID != identity.GetClientId() {
			response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden, "caller is not the target application", nil))
			return nil, nil, "", false
		}
	} else {
		// 先判定权限再查询应用：无权限调用方不能通过 404/403 差异枚举应用是否存在。
		decision, err := r.auth.Authorize(ctx, &authpb.AuthorizeRequest{
			Token: token, TenantId: tenantID, Resource: "/api/v1/apps/:id",
			Action: "update", PermissionResource: "app:update", PermissionAction: "update",
		})
		if err != nil {
			response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "authorization unavailable", nil))
			return nil, nil, "", false
		}
		if decision != nil && decision.GetErrorCode() == response.CodeStateUnavailable {
			response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "authorization unavailable",
				map[string]any{"error_code": decision.GetErrorCode()}))
			return nil, nil, "", false
		}
		if decision == nil || !decision.GetAllowed() || decision.GetErrorCode() != "" {
			response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden, "permission denied", nil))
			return nil, nil, "", false
		}
		app, err := r.apps.GetByID(ctx, appID)
		if err != nil && !errors.Is(err, repository.ErrNotFound) {
			response.Fail(c.Writer, err)
			return nil, nil, "", false
		}
		if app == nil {
			response.Fail(c.Writer, response.NewAPIError(response.CodeNotFound, "app not found", nil))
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
	if !r.acquireSlot() {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "domain verification is busy", nil))
		return
	}
	result, err := r.domains.Start(ctx, appID, name)
	if err != nil {
		r.releaseSlot()
		response.Fail(c.Writer, err)
		return
	}
	// 202 后由 IAM 主动拉取；后台任务不继承请求 timeout，也不把失败伪装成成功。
	if !r.launchVerification(appID, name, tenantOf(ctx)) {
		r.releaseSlot()
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "domain verification is busy", nil))
		return
	}
	c.JSON(http.StatusAccepted, result)
}

func (r *Router) confirmVerification(c *gin.Context) {
	appID := strings.TrimSpace(c.Param("appID"))
	name := strings.TrimSpace(c.Param("domain"))
	ctx, cancel, _, ok := r.authorizeCaller(c, appID)
	if !ok {
		return
	}
	defer cancel()
	if !r.acquireSlot() {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "domain verification is busy", nil))
		return
	}
	defer r.releaseSlot()
	verifyCtx, verifyCancel := context.WithTimeout(ctx, verificationTimeout)
	defer verifyCancel()
	result, err := r.domains.Complete(verifyCtx, appID, name)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	c.JSON(http.StatusOK, result)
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
