package handler

import (
	"net/http"
	"strings"

	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
)

// CombinedRouter 把三个鉴权语义不同的面挂在同一端口：
//   - /scim/v2/*：SCIM 供应端点，用 SCIM Token 鉴权；
//   - /api/v1/apps/{id}/permission-points 与 /api/v1/apps/{id}/domains/{domain}/verify*：
//     应用自助面，用应用自身的 client_credentials token 或具备 app:update 的管理员鉴权；
//   - 其余：管理 API，走 gRPC 鉴权中间件与路由声明的 RBAC 判定。
//
// 三者不能共用一套中间件：SCIM Token 与应用 token 都不是租户用户会话，
// 混进管理面中间件会让「路由未声明即拒绝」这条 fail-closed 规则失效。
type CombinedRouter struct {
	admin   http.Handler
	scim    http.Handler
	appSelf http.Handler
	ready   func() bool
}

func NewCombinedRouter(admin, scim http.Handler) *CombinedRouter {
	return &CombinedRouter{admin: admin, scim: scim}
}

// WithAppSelfService 挂载统一的应用自助面（权限点注册与域名验证）。未挂载时对应路径
// 返回 404，不会回落到管理面（否则会用管理面鉴权去解释应用 token）。
func (c *CombinedRouter) WithAppSelfService(appSelf http.Handler) *CombinedRouter {
	c.appSelf = appSelf
	return c
}

// WithHealth 注入 readiness 判定；/healthz 与 /readyz 不经过鉴权与租户中间件。
func (c *CombinedRouter) WithHealth(ready func() bool) *CombinedRouter {
	c.ready = ready
	return c
}

func (c *CombinedRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	switch req.URL.Path {
	case "/healthz":
		httpmiddleware.HealthHandler()(w, req)
		return
	case "/readyz":
		httpmiddleware.ReadinessHandler(c.ready)(w, req)
		return
	}
	// 所有挂载面共用的请求体上限（1 MiB）：管理面、SCIM、应用自助面都在这里
	// 统一收口。各解码入口还会各自检查并映射成 400，这一层兜住直接读 body 的路径。
	req.Body = httpmiddleware.LimitBody(req.Body)
	if strings.HasPrefix(req.URL.Path, "/scim/v2") {
		if c.scim != nil {
			c.scim.ServeHTTP(w, req)
			return
		}
		http.NotFound(w, req)
		return
	}
	if isAppSelfServicePath(req.URL.Path) {
		if c.appSelf != nil {
			c.appSelf.ServeHTTP(w, req)
			return
		}
		http.NotFound(w, req)
		return
	}
	c.admin.ServeHTTP(w, req)
}

// isAppSelfServicePath 精确匹配应用自助面路径（权限点清单与域名验证），
// 避免按前缀把 /api/v1/apps 的其它管理面子路径误导流而绕过管理面鉴权。
func isAppSelfServicePath(path string) bool {
	return isAppPermissionPointsPath(path) || isAppDomainPath(path)
}
func isAppDomainPath(path string) bool {
	const prefix = "/api/v1/apps/"
	for _, suffix := range []string{"/verify", "/verify/confirm", "/verify-status"} {
		if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
			continue
		}
		rest := strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix)
		parts := strings.Split(rest, "/")
		if len(parts) == 3 && parts[0] != "" && parts[1] == "domains" && parts[2] != "" {
			return true
		}
	}
	return false
}

func isAppPermissionPointsPath(path string) bool {
	const prefix = "/api/v1/apps/"
	const suffix = "/permission-points"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return false
	}
	appID := strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix)
	return appID != "" && !strings.Contains(appID, "/")
}
