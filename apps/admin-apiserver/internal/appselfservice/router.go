// Package appselfservice 提供应用自助面（权限点清单注册与域名验证）。
//
// 它与管理面分开的原因：调用方既可以是应用自身（client_credentials token），
// 也可以是持有 app:update 权限的租户管理员；两套语义不混入管理面中间件，
// 且所有应用自助端点共享唯一的 authorizeCaller 鉴权边界。
package appselfservice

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
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

const (
	maxConcurrentVerifications = 8
	verificationTimeout        = 10 * time.Second
)

// Authorizer 是自助面需要的两个 auth-service RPC：验签解析身份，以及
// 租户管理员代操作时的管理面权限判定。
type Authorizer interface {
	ValidateToken(ctx context.Context, in *authpb.ValidateTokenRequest, opts ...grpc.CallOption) (*authpb.ValidateTokenResponse, error)
	Authorize(ctx context.Context, in *authpb.AuthorizeRequest, opts ...grpc.CallOption) (*authpb.AuthorizeResponse, error)
}

// AppReader 是应用注册信息的最小读取面。
type AppReader interface {
	GetByID(ctx context.Context, id string) (*domain.App, error)
}

// Router 挂载所有应用自助端点，共享唯一的 authorizeCaller 鉴权边界与优雅关闭。
type Router struct {
	engine  *gin.Engine
	auth    Authorizer
	apps    AppReader
	points  *service.AppPermissionService
	domains *service.AppDomainService

	bgCtx  context.Context
	cancel context.CancelFunc
	slots  chan struct{}
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

// NewRouter 构造统一的应用自助面；任一依赖缺失都是装配错误。
func NewRouter(
	auth Authorizer,
	apps AppReader,
	points *service.AppPermissionService,
	domains *service.AppDomainService,
) *Router {
	if auth == nil || apps == nil || points == nil || domains == nil {
		panic("appselfservice: incomplete dependencies")
	}
	bgCtx, cancel := context.WithCancel(context.Background())
	engine := gin.New()
	if err := engine.SetTrustedProxies(httpmiddleware.MustTrustedProxiesFromEnv()); err != nil {
		panic("appselfservice: trusted proxies: " + err.Error())
	}
	engine.Use(gin.Recovery())

	r := &Router{
		engine: engine, auth: auth, apps: apps, points: points, domains: domains,
		bgCtx: bgCtx, cancel: cancel, slots: make(chan struct{}, maxConcurrentVerifications),
	}
	engine.PUT("/api/v1/apps/:appID/permission-points", r.setPermissionPoints)
	engine.POST("/api/v1/apps/:appID/domains/:domain/verify", r.startVerification)
	engine.POST("/api/v1/apps/:appID/domains/:domain/verify/confirm", r.confirmVerification)
	engine.GET("/api/v1/apps/:appID/domains/:domain/verify-status", r.verificationStatus)
	return r
}

func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.engine.ServeHTTP(w, req)
}

// Shutdown 取消后台域名验证并等待已启动任务退出；与 HTTP server 的优雅关闭共用超时。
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

// authorizeCaller 是所有应用自助端点的唯一鉴权边界：
//  1. 校验 Bearer token 与 X-Tenant-ID，并向 auth-service 验签。
//  2. service actor 只能操作自身 client_id 对应的目标应用，不匹配一律 403（防枚举）。
//  3. 管理员代操作先做 app:update 授权判定，再查目标应用（无权限时绝不通过 404/403 差异泄露应用是否存在）。
func (r *Router) authorizeCaller(c *gin.Context, appID string) (context.Context, context.CancelFunc, *domain.App, bool) {
	tenantID := strings.TrimSpace(c.GetHeader("X-Tenant-ID"))
	token := bearerToken(c.GetHeader("Authorization"))
	if token == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeUnauthorized, "authorization token is required", nil))
		return nil, nil, nil, false
	}
	if tenantID == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeTenantMissing, "X-Tenant-ID is required", nil))
		return nil, nil, nil, false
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
		return nil, nil, nil, false
	}
	if identity == nil || !identity.GetValid() || identity.GetUserId() == "" || identity.GetTenantId() != tenantID {
		code := response.CodeUnauthorized
		if identity != nil && identity.GetErrorCode() == "STATE_UNAVAILABLE" {
			code = response.CodeStateUnavailable
		}
		response.Fail(c.Writer, response.NewAPIError(code, "token is not valid", nil))
		return nil, nil, nil, false
	}
	ctx = domain.WithUser(ctx, identity.GetUserId())

	var app *domain.App
	if identity.GetActorType() == "service" {
		app, err = r.apps.GetByID(ctx, appID)
		if err != nil || app == nil || app.ClientID == "" || app.ClientID != identity.GetClientId() {
			response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden, "caller is not the target application", nil))
			return nil, nil, nil, false
		}
	} else {
		decision, err := r.auth.Authorize(ctx, &authpb.AuthorizeRequest{
			Token: token, TenantId: tenantID, Resource: "/api/v1/apps/:id",
			Action: "update", PermissionResource: "app:update", PermissionAction: "update",
		})
		if err != nil {
			response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "authorization unavailable", nil))
			return nil, nil, nil, false
		}
		if decision != nil && decision.GetErrorCode() == response.CodeStateUnavailable {
			response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "authorization unavailable",
				map[string]any{"error_code": decision.GetErrorCode()}))
			return nil, nil, nil, false
		}
		if decision == nil || !decision.GetAllowed() || decision.GetErrorCode() != "" {
			response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden, "permission denied", nil))
			return nil, nil, nil, false
		}
		app, err = r.apps.GetByID(ctx, appID)
		if err != nil && !errors.Is(err, repository.ErrNotFound) {
			response.Fail(c.Writer, err)
			return nil, nil, nil, false
		}
		if app == nil {
			response.Fail(c.Writer, response.NewAPIError(response.CodeNotFound, "app not found", nil))
			return nil, nil, nil, false
		}
	}

	released = true
	return ctx, cancel, app, true
}

func (r *Router) setPermissionPoints(c *gin.Context) {
	appID := strings.TrimSpace(c.Param("appID"))
	ctx, cancel, app, ok := r.authorizeCaller(c, appID)
	if !ok {
		return
	}
	defer cancel()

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
