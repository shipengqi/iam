package httpsurface

import (
	"errors"
	"github.com/iam-platform/iam/packages/go/platform/pagelinks"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// WantsHTML is used only on declared browser navigation routes. An explicit
// JSON format preserves programmatic federation callbacks, including POST ACS.
func WantsHTML(req *http.Request) bool {
	if req.URL.Query().Get("format") == "json" {
		return false
	}
	for _, entry := range strings.Split(req.Header.Get("Accept"), ",") {
		media, params, err := mime.ParseMediaType(strings.TrimSpace(entry))
		if err != nil || media != "text/html" {
			continue
		}
		if q, ok := params["q"]; ok {
			quality, err := strconv.ParseFloat(q, 64)
			if err != nil || quality <= 0 || quality > 1 {
				continue
			}
		}
		return true
	}
	return false
}

// NavigationFailure retains the caller's JSON contract when HTML is not requested.
// Recoverable retries are opt-in: callbacks may already have consumed one-time state.
func NavigationFailure(c *gin.Context, status int, code string, retryable bool, jsonFailure func()) {
	c.Writer.Header().Add("Vary", "Accept, Accept-Language")
	if !WantsHTML(c.Request) {
		jsonFailure()
		return
	}
	if base, _ := c.Get("iam.pages-base"); base != nil {
		if raw, ok := base.(string); ok && pagelinks.ValidateBase(raw) == nil {
			target, _ := url.Parse(raw)
			target.Path = strings.TrimRight(target.Path, "/") + "/error"
			target.RawPath, target.Fragment = "", ""
			category := "invalid_request"
			if status == 429 {
				category = "rate_limited"
			} else if status >= 500 {
				category = "service_unavailable"
			}
			query := url.Values{"error": {category}}
			if tenant := c.Param("tenantID"); tenant != "" {
				query.Set("tenant_id", tenant)
			} else if tenant := c.Request.Header.Get("X-Tenant-ID"); tenant != "" {
				query.Set("tenant_id", tenant)
			} else if tenant := c.Query("tenant_id"); tenant != "" {
				query.Set("tenant_id", tenant)
			}
			target.RawQuery = query.Encode()
			c.Writer.Header().Set("Cache-Control", "no-store")
			c.Writer.Header().Set("Referrer-Policy", "no-referrer")
			http.Redirect(c.Writer, c.Request, target.String(), http.StatusSeeOther)
			return
		}
	}
	title, detail, retry := "无法完成请求", "请求无效、已过期或无法完成，请返回应用重新发起操作。", ""
	if status == http.StatusTooManyRequests {
		title, detail = "请求过于频繁", "请求过于频繁，请稍后再试。"
	} else if status >= 500 {
		title, detail = "服务暂时不可用", "暂时无法完成操作，请稍后返回应用重试。"
	}
	if retryable && c.Request.Method == http.MethodGet && (status == 429 || status >= 500) {
		retry = "稍后重试"
	}
	lang := "zh-CN"
	if strings.HasPrefix(strings.ToLower(c.Request.Header.Get("Accept-Language")), "en") {
		lang = "en"
		title, detail = "Unable to complete request", "This request is invalid, expired or cannot be completed. Return to your application and start again."
		if status == 429 {
			title, detail = "Too many requests", "Requests are too frequent. Please wait before trying again."
		} else if status >= 500 {
			title, detail = "Service temporarily unavailable", "We cannot complete this operation. Return to your application and try again later."
		}
		if retry != "" {
			retry = "Try again later"
		}
	}
	w := c.Writer
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Language", lang)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.WriteHeader(status)
	_ = navigationErrorPage.Execute(w, struct{ Lang, Title, Detail, Retry, Code string }{lang, title, detail, retry, code})
}

// Fail is the surface's error entry point. Only explicitly declared navigation
// routes negotiate HTML; ordinary API routes never change response shape.
func Fail(c *gin.Context, err error) {
	if navigation, _ := c.Get("iam.browser-navigation"); navigation != true {
		response.Fail(c.Writer, err)
		return
	}
	var api *response.APIError
	if !errors.As(err, &api) || api == nil {
		api = response.Internal(err)
	}
	NavigationFailure(c, api.HTTPStatus, api.Code, false, func() { response.Fail(c.Writer, err) })
}

var navigationErrorPage = template.Must(template.New("navigation-error").Parse(`<!doctype html>
<html lang="{{.Lang}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}} · IAM</title>
<style>:root{color-scheme:light dark}*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:Canvas;color:CanvasText;font:16px/1.6 system-ui,sans-serif}main{width:100%;max-width:460px;border:1px solid GrayText;border-radius:16px;padding:32px}h1{font-size:24px;margin:12px 0}p{margin:16px 0}small{overflow-wrap:anywhere}a{display:inline-block;margin:12px 0;padding:10px 20px;border:1px solid LinkText;border-radius:8px;color:LinkText}a:focus-visible{outline:3px solid Highlight;outline-offset:4px}</style></head>
<body><main role="alert"><strong>IAM</strong><h1>{{.Title}}</h1><p>{{.Detail}}</p>{{if .Retry}}<a href="">{{.Retry}}</a>{{end}}<p><small>{{.Code}}</small></p></main></body></html>`))
