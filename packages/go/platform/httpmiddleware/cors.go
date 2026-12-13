// Package httpmiddleware 提供跨服务共享的 HTTP 中间件（CORS 等）。
package httpmiddleware

import (
	"net/http"
	"os"
	"strings"
)

// CORSConfig 是跨域配置。AllowedOrigins 为空时不启用中间件行为（只透传）。
type CORSConfig struct {
	AllowedOrigins []string // 精确匹配；"*" 表示允许任意来源（不携带凭据）
	AllowMethods   []string
	AllowHeaders   []string
}

// CORSFromEnv 从环境变量读取白名单（逗号分隔）：
// CORS_ALLOWED_ORIGINS、CORS_ALLOW_METHODS、CORS_ALLOW_HEADERS。
func CORSFromEnv() CORSConfig {
	return CORSConfig{
		AllowedOrigins: splitEnv("CORS_ALLOWED_ORIGINS"),
		AllowMethods:   orDefault(splitEnv("CORS_ALLOW_METHODS"), []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}),
		AllowHeaders:   orDefault(splitEnv("CORS_ALLOW_HEADERS"), []string{"Authorization", "Content-Type", "X-Tenant-ID", "X-Org-ID", "X-Resource-Owner"}),
	}
}

// CORS 返回标准 net/http 中间件。仅当请求 Origin 在白名单中才写入 CORS 头；
// OPTIONS 预检直接 204。未配置白名单时不写入任何头（浏览器按同源策略拦截）。
//
// 凭据（Cookie）只在精确命中白名单时才允许携带：通配符命中回写
// "Access-Control-Allow-Origin: *" 且不下发 Allow-Credentials，因为
// "*" 与 Allow-Credentials: true 并存等于允许任意站点发起带凭据的跨域请求。
func CORS(cfg CORSConfig) func(http.Handler) http.Handler {
	enabled := len(cfg.AllowedOrigins) > 0
	methods := strings.Join(cfg.AllowMethods, ", ")
	headers := strings.Join(cfg.AllowHeaders, ", ")
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !enabled {
				next.ServeHTTP(w, r)
				return
			}
			// 响应是否带 CORS 头取决于 Origin，必须始终声明 Vary，否则共享缓存
			// 可能把某个来源的响应复用给另一个来源。
			addVary(w.Header(), "Origin")

			allowOrigin, allowCredentials := resolveOrigin(r.Header.Get("Origin"), cfg.AllowedOrigins)
			if allowOrigin == "" {
				next.ServeHTTP(w, r)
				return
			}
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", allowOrigin)
			if allowCredentials {
				h.Set("Access-Control-Allow-Credentials", "true")
			}
			if methods != "" {
				h.Set("Access-Control-Allow-Methods", methods)
			}
			if headers != "" {
				h.Set("Access-Control-Allow-Headers", headers)
			}
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// resolveOrigin 决定响应写哪个 Allow-Origin 值，以及是否允许携带凭据。
// 精确白名单命中回显 Origin 并允许凭据；只有通配符命中时返回 "*" 且禁止凭据；
// 未命中返回空串，表示不写任何 CORS 头。
func resolveOrigin(origin string, list []string) (allowOrigin string, allowCredentials bool) {
	if origin == "" {
		return "", false
	}
	wildcard := false
	for _, item := range list {
		if strings.TrimSpace(item) == "*" {
			wildcard = true
			continue
		}
		if strings.EqualFold(strings.TrimSpace(item), origin) {
			return origin, true
		}
	}
	if wildcard {
		return "*", false
	}
	return "", false
}

// addVary 追加 Vary 字段，避免覆盖既有值，也避免重复追加同一字段。
func addVary(h http.Header, value string) {
	for _, existing := range h.Values("Vary") {
		for _, part := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(part), value) {
				return
			}
		}
	}
	h.Add("Vary", value)
}

func splitEnv(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func orDefault(v, def []string) []string {
	if len(v) == 0 {
		return def
	}
	return v
}
