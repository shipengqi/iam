// Package httpsurface 是 auth-service 唯一的 HTTP seam。
//
// 一个 Surface 持有一个 gin.Engine 与一张 route table；租户解析、JSON 解码、
// Cookie 安全策略、错误映射与租户准入都在它的 interface 之下。各端点只声明
// 自己的策略（要不要租户、从哪取租户、限流中间件），业务处理器不再各自写
// X-Tenant-ID 检查、cookieSecure、decodeJSON 或错误前缀分发。
package httpsurface

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// TenantPolicy 声明端点从哪里解析租户。
type TenantPolicy int

const (
	// TenantNone 表示端点不读取租户事实（如发现文档、JWKS、userinfo）。
	TenantNone TenantPolicy = iota
	// TenantHeader 从 X-Tenant-ID 解析；缺失统一返回 CodeTenantMissing。
	TenantHeader
	// TenantPathParam 从路径参数解析，并拒绝与 header/query 声明冲突。
	TenantPathParam
)

// Route 是一个端点的全部声明。
type Route struct {
	Method string
	Path   string
	// Tenant 与 TenantParam 是租户来源策略；TenantNone 时 TenantParam 可空。
	Tenant      TenantPolicy
	TenantParam string
	// Middlewares 是端点级的策略中间件（限流等），按声明顺序执行。
	Middlewares []gin.HandlerFunc
	Handler     gin.HandlerFunc
	// BrowserNavigation explicitly opts into HTML errors, including tenant failures.
	BrowserNavigation bool
}

// Deps 是 Surface 的构造期 interface。
type Deps struct {
	// Admission 可为 nil（仅用于不读取租户的端点装配），调用 Admit 时会 fail-closed。
	Admission tenantadmission.TenantAdmission
	// SecureCookie 是部署级 HTTPS 判定；未注入时只信任 r.TLS。
	SecureCookie func(*http.Request) bool
	// Before 是全部端点共用的前置中间件（如把请求设备事实放进 ctx），
	// 在租户解析之前执行，让每个 handler 及其下游 completion 读到同一份事实。
	// surface 不解释它的语义，只保证它先于一切端点自己的中间件与处理器。
	Before       []gin.HandlerFunc
	PagesBaseURL string
}

// Surface 是 HTTP 模块本身。
type Surface struct {
	engine       *gin.Engine
	admission    tenantadmission.TenantAdmission
	secureCookie func(*http.Request) bool
	before       []gin.HandlerFunc
	pagesBaseURL string
}

func New(deps Deps) *Surface {
	s := &Surface{engine: gin.New(), admission: deps.Admission, secureCookie: deps.SecureCookie, before: deps.Before, pagesBaseURL: deps.PagesBaseURL}
	// 默认不信任任何代理头：X-Forwarded-For 可伪造，不能让它决定限流身份与审计 IP。
	if err := s.engine.SetTrustedProxies(httpmiddleware.MustTrustedProxiesFromEnv()); err != nil {
		panic("httpsurface: configure trusted proxies: " + err.Error())
	}
	s.engine.Use(gin.Recovery())
	return s
}

func (s *Surface) ServeHTTP(w http.ResponseWriter, req *http.Request) { s.engine.ServeHTTP(w, req) }

// SetSecureCookiePolicy 更新部署级 HTTPS 判定；已注册的路由共享同一份策略。
// 这是请求级 Cookie 策略的唯一写入口：生产只在装配层构造一个 Surface 后调用一次，
// 各端点模块不持有也不改写策略。
func (s *Surface) SetSecureCookiePolicy(fn func(*http.Request) bool) {
	if fn != nil {
		s.secureCookie = fn
	}
}

// Routes 把端点声明安装到唯一 route table。重复安装同一路径是装配错误，
// gin 会在构造期 panic，不会静默丢弃后注册的路径。
func (s *Surface) Routes(routes ...Route) {
	for _, route := range routes {
		chain := make([]gin.HandlerFunc, 0, len(s.before)+len(route.Middlewares)+2)
		if route.BrowserNavigation {
			chain = append(chain, func(c *gin.Context) {
				c.Set("iam.browser-navigation", true)
				c.Set("iam.pages-base", s.pagesBaseURL)
				c.Next()
			})
		}
		chain = append(chain, s.before...)
		if route.Tenant != TenantNone {
			chain = append(chain, s.tenantMiddleware(route))
		}
		chain = append(chain, route.Middlewares...)
		chain = append(chain, route.Handler)
		s.engine.Handle(route.Method, route.Path, chain...)
	}
}

// tenantMiddleware 是全部端点共用的请求级租户事实解析点。
func (s *Surface) tenantMiddleware(route Route) gin.HandlerFunc {
	return func(c *gin.Context) {
		tenant, apiErr := s.tenant(c, route)
		if apiErr != nil {
			Fail(c, apiErr)
			c.Abort()
			return
		}
		// 所有带租户的端点共享同一个请求级准入备忘录：/token、/login 与
		// /authorize 一样会在一次请求内多次 Admit（handler 纵深防御 + 签发门禁），
		// memo 让重复调用复用首次结果，底层 LoadVersion 每请求只查一次库。
		ctx := credentialgate.WithMemo(tenantadmission.WithRequestMemo(
			domain.WithTenant(c.Request.Context(), tenant)))
		c.Request = c.Request.WithContext(ctx)
		// 下游仍按 X-Tenant-ID 读取同一个事实；这里保证它与路径参数一致。
		c.Request.Header.Set("X-Tenant-ID", tenant)
		c.Next()
	}
}

func (s *Surface) tenant(c *gin.Context, route Route) (string, *response.APIError) {
	if route.Tenant == TenantPathParam {
		tenant := strings.TrimSpace(c.Param(route.TenantParam))
		if tenant == "" || strings.ContainsAny(tenant, "/\\") {
			return "", response.NewAPIError(response.CodeValidation, "invalid identity domain", nil)
		}
		for _, candidate := range []string{
			strings.TrimSpace(c.Request.Header.Get("X-Tenant-ID")),
			strings.TrimSpace(c.Query("tenant_id")),
		} {
			if candidate != "" && candidate != tenant {
				return "", response.NewAPIError(response.CodeValidation, "conflicting identity domain", nil)
			}
		}
		return tenant, nil
	}
	tenant := strings.TrimSpace(c.Request.Header.Get("X-Tenant-ID"))
	if tenant == "" {
		return "", response.NewAPIError(response.CodeTenantMissing, "X-Tenant-ID header is required", nil)
	}
	return tenant, nil
}

// TenantID 返回已由 middleware 归一化的租户事实；不在这里重复校验。
func (s *Surface) TenantID(req *http.Request) string {
	return strings.TrimSpace(req.Header.Get("X-Tenant-ID"))
}

// TenantContext 用已解析的租户构造可信 context，供需要显式绑定的业务调用。
func (s *Surface) TenantContext(req *http.Request) (context.Context, string) {
	tenant := s.TenantID(req)
	return domain.WithTenant(req.Context(), tenant), tenant
}

// DecodeJSON 是唯一 JSON 解码入口：未知字段一律拒绝、请求体有上限，
// 错误统一映射 400。
//
// 上限必须在这里而不是在中间件里：中间件只能限制 Content-Length 或
// 包一层 reader，端点一旦直接读 c.Request.Body（联邦 LDAP 登录就是这样）
// 就绕过去了。解码入口是每条 JSON 请求都必经的一处。
func (s *Surface) DecodeJSON(req *http.Request, dst any) error {
	dec := json.NewDecoder(httpmiddleware.LimitBody(req.Body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		// 超限与语法错误分开报：前者说明客户端在发不该发的东西，
		// 后者说明请求格式不对。两者都是 400，code 不变。
		if httpmiddleware.IsBodyTooLarge(err) {
			return response.NewAPIError(response.CodeValidation, "request body too large", nil)
		}
		return response.NewAPIError(response.CodeValidation, "invalid JSON body", nil)
	}
	return nil
}

// CookieSecure 是唯一 Cookie 安全策略入口。
func (s *Surface) CookieSecure(req *http.Request) bool {
	if s == nil || s.secureCookie == nil {
		return httpmiddleware.SecureFromRequest(req)
	}
	return s.secureCookie(req)
}

// Admit 是端点读取租户准入的唯一切面：任何错误原样上抛，禁止吞错降级。
func (s *Surface) Admit(ctx context.Context, tenantID string) (*tenantadmission.Admission, error) {
	if s == nil || s.admission == nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "tenant admission is not configured", nil)
	}
	return s.admission.Admit(ctx, tenantID)
}
