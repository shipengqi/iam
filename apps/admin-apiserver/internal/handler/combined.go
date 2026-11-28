package handler

import "net/http"

// CombinedRouter 把 SCIM 供应端点与管理 API 挂在同一端口。
// SCIM 使用独立的 Bearer Token 鉴权，不经过 admin API 的 gRPC 鉴权中间件。
type CombinedRouter struct {
	admin http.Handler
	scim  http.Handler
}

func NewCombinedRouter(admin, scim http.Handler) *CombinedRouter {
	return &CombinedRouter{admin: admin, scim: scim}
}

func (c *CombinedRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if len(req.URL.Path) >= 8 && req.URL.Path[:8] == "/scim/v2" {
		if c.scim != nil {
			c.scim.ServeHTTP(w, req)
			return
		}
		http.NotFound(w, req)
		return
	}
	c.admin.ServeHTTP(w, req)
}
