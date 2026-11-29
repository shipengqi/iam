// Package httpmiddleware 提供跨服务共享的 HTTP 中间件（CORS 等）。
package httpmiddleware

import (
	"net/http"
	"os"
	"strings"
)

// CORSConfig 是跨域配置。AllowedOrigins 为空时不启用中间件行为（只透传）。
type CORSConfig struct {
	AllowedOrigins []string // 精确匹配；"*" 表示允许任意来源（不携带凭据时）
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
func CORS(cfg CORSConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if origin == "" || !allowed(origin, cfg.AllowedOrigins) {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Methods", strings.Join(cfg.AllowMethods, ", "))
			w.Header().Set("Access-Control-Allow-Headers", strings.Join(cfg.AllowHeaders, ", "))
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func allowed(origin string, list []string) bool {
	for _, item := range list {
		if item == "*" || strings.EqualFold(item, origin) {
			return true
		}
	}
	return false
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
