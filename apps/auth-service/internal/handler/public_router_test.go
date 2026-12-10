package handler_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantresolver"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/appbranding"
	"github.com/iam-platform/iam/packages/go/platform/brandresolve"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

// defaultBrands 是无数据库装配下的已发布品牌读取桩；与生产 reader 跨同一 seam。
func defaultBrands() tenantbranding.Reader {
	return tenantbranding.StaticReader{Config: tenantbranding.Default("t1")}
}

type noAppOverlay struct{}

func (noAppOverlay) PublishedByClientID(context.Context, string, string) (appbranding.Overlay, bool, error) {
	return appbranding.Overlay{}, false, nil
}

// brandResolverFor 用无覆盖的 app source 包装租户 reader，复用同一 seam；
// 无数据库测试不需要构造真实 Gorm 来源。
func brandResolverFor(reader tenantbranding.Reader) brandresolve.Resolver {
	resolver, err := brandresolve.New(reader, noAppOverlay{})
	if err != nil {
		panic(err)
	}
	return resolver
}

func defaultResolver() *tenantresolver.Service {
	return tenantresolver.New(tenantresolver.StaticStore{Entries: map[string]tenantresolver.TenantRef{
		"corp.com": {ID: "t1", Status: "active"},
	}})
}

type failingBrandReader struct{}

func (failingBrandReader) Published(context.Context, string) (tenantbranding.Config, error) {
	return tenantbranding.Config{}, errors.New("branding store unavailable")
}

// publicAdmission 返回一个已准入、携带给定租户配置的桩。
func publicAdmission(cfg domain.TenantConfig) tenantadmission.TenantAdmission {
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	return adm
}

func TestPublicConfigEndpoint(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaImageEnabled = true
	cfg.Auth.Features = map[string]bool{"passkey": true}
	cfg.Login.BehaviorCaptchaAfter = 5
	router := handler.NewPublicRouter(publicAdmission(cfg), brandResolverFor(defaultBrands()), defaultResolver())

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/public/tenants/t1/config", nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var env response.Envelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	data, _ := env.Data.(map[string]any)
	auth, _ := data["auth"].(map[string]any)
	login, _ := data["login"].(map[string]any)
	features, _ := auth["features"].(map[string]any)
	if auth["captcha_image_enabled"] != true || features["passkey"] != true {
		t.Fatalf("unexpected config: %v", data)
	}
	// 行为开关必须投影：高风险入口按它决定首屏挑战类型，缺字段会让双开配置
	// 首屏渲染图像、服务端却恒要行为，提交后收到 CAPTCHA_INVALID 而卡死。
	if auth["captcha_behavior_enabled"] != cfg.Auth.CaptchaBehaviorEnabled {
		t.Fatalf("behavior flag not projected: %v", auth)
	}
	if _, leaked := auth["captcha_mode"]; leaked {
		t.Fatalf("legacy captcha_mode leaked: %v", auth)
	}
	if _, leaked := login["captcha_after"]; leaked {
		t.Fatalf("risk threshold leaked into public config: %v", login)
	}
}

// TestPublicConfigFailsClosedOnAdmissionUnavailable 守护「吞错返回默认策略」已删除：
// 准入失败必须 503，且响应体不得包含任何策略字段。
func TestPublicConfigFailsClosedOnAdmissionUnavailable(t *testing.T) {
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.UnavailableDenial())
	router := handler.NewPublicRouter(stub, brandResolverFor(defaultBrands()), defaultResolver())

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/public/tenants/t1/config", nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body = %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "min_length") || strings.Contains(w.Body.String(), "captcha_mode") {
		t.Fatalf("denied config must not leak policy: %s", w.Body.String())
	}
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", stub.CallCount())
	}
}

func TestPublicBrandingFallback(t *testing.T) {
	router := handler.NewPublicRouter(tenantadmission.NewStubAdmission(), brandResolverFor(defaultBrands()), defaultResolver())
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/public/tenants/t1/branding", nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var env response.Envelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	data, _ := env.Data.(map[string]any)
	if data["tenantId"] != "t1" || data["productName"] != "Workforce ID" {
		t.Fatalf("unexpected branding: %v", data)
	}
}

// TestPublicBrandingDefaultsComeFromModule 是漂移测试：公开端点不再自带字面量，
// 默认值必须与 tenantbranding（进而 mail.DefaultBrand）逐字段一致。
func TestPublicBrandingDefaultsComeFromModule(t *testing.T) {
	router := handler.NewPublicRouter(tenantadmission.NewStubAdmission(), brandResolverFor(defaultBrands()), defaultResolver())
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/api/v1/public/tenants/t1/branding", nil))
	var env response.Envelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	data, _ := env.Data.(map[string]any)
	want := tenantbranding.Default("t1")
	for key, expected := range map[string]any{
		"tenantId": want.TenantID, "productName": want.ProductName,
		"organizationName": want.OrganizationName, "copyright": want.Copyright,
		"primaryColor": want.PrimaryColor,
	} {
		if data[key] != expected {
			t.Errorf("%s = %v, want %v", key, data[key], expected)
		}
	}
	if _, leaked := data["draftVersion"]; leaked {
		t.Fatal("public branding must not expose draft metadata")
	}
}

// TestPublicBrandingFailsClosedOnReadError 守护「DB 故障不等于没配品牌」：
// 读不到已发布品牌就 503，且响应体不携带任何默认品牌字段。
func TestPublicBrandingFailsClosedOnReadError(t *testing.T) {
	router := handler.NewPublicRouter(tenantadmission.NewStubAdmission(), brandResolverFor(failingBrandReader{}), defaultResolver())
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/api/v1/public/tenants/t1/branding", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body = %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "Workforce ID") || strings.Contains(w.Body.String(), "primaryColor") {
		t.Fatalf("failed branding read must not return a default brand: %s", w.Body.String())
	}
}

// TestPublicBrandingPublishesValidatedLoginFlags 确认公开路径的登录开关是
// 受控 wire 形状，而不是 any 透传。
func TestPublicBrandingPublishesValidatedLoginFlags(t *testing.T) {
	no, yes := false, true
	brand := tenantbranding.Default("t1")
	brand.Login = &tenantbranding.LoginFlags{ShowRegister: &no, ShowForgotPassword: &yes}
	router := handler.NewPublicRouter(tenantadmission.NewStubAdmission(),
		brandResolverFor(tenantbranding.StaticReader{Config: brand}), defaultResolver())
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/api/v1/public/tenants/t1/branding", nil))
	var env response.Envelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	data, _ := env.Data.(map[string]any)
	login, ok := data["login"].(map[string]any)
	if !ok || login["showRegister"] != false || login["showForgotPassword"] != true {
		t.Fatalf("login flags = %v", data["login"])
	}
}

// TestPublicBrandingPublishesCopy 确认标语随已发布品牌一起下发：托管页只读这一个
// 端点，标语若被过滤掉，租户在管理台配的文案就永远不会生效。
func TestPublicBrandingPublishesCopy(t *testing.T) {
	brand := tenantbranding.Default("t1")
	brand.Login = &tenantbranding.LoginFlags{Copy: map[string]tenantbranding.LoginCopy{
		"zh-CN": {Headline: "欢迎回到\n你的工作空间", Desc: "一次登录。"},
	}}
	router := handler.NewPublicRouter(tenantadmission.NewStubAdmission(),
		brandResolverFor(tenantbranding.StaticReader{Config: brand}), defaultResolver())
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/api/v1/public/tenants/t1/branding", nil))
	var env response.Envelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	data, _ := env.Data.(map[string]any)
	login, ok := data["login"].(map[string]any)
	if !ok {
		t.Fatalf("login = %v", data["login"])
	}
	copied, ok := login["copy"].(map[string]any)["zh-CN"].(map[string]any)
	if !ok || copied["headline"] != "欢迎回到\n你的工作空间" || copied["desc"] != "一次登录。" {
		t.Fatalf("copy = %v", login["copy"])
	}
}

// TestPublicAdmissionIsRequired 说明准入是构造必需依赖：nil 在装配期 panic，
// 不会退化成「返回默认策略」的只读路径。
func TestPublicAdmissionIsRequired(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("nil admission must panic at wiring time")
		}
	}()
	_ = handler.NewPublicRouter(nil, nil, defaultResolver())
}

func TestPublicTenantDiscoveryEndpoint(t *testing.T) {
	router := handler.NewPublicRouter(tenantadmission.NewStubAdmission(), brandResolverFor(defaultBrands()), defaultResolver())

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/api/v1/public/tenant-discovery?email=Alice%40CORP.COM", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var env response.Envelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	data, _ := env.Data.(map[string]any)
	if data["tenant_id"] != "t1" {
		t.Fatalf("tenant discovery = %v", data)
	}
}

func TestPublicTenantDiscoveryFailsClosed(t *testing.T) {
	router := handler.NewPublicRouter(tenantadmission.NewStubAdmission(), brandResolverFor(defaultBrands()), defaultResolver())
	for _, tc := range []struct {
		name string
		path string
		code string
	}{
		{"unknown", "/api/v1/public/tenant-discovery?email=alice%40unknown.example", tenantresolver.CodeTenantNotFound},
		{"non-email", "/api/v1/public/tenant-discovery?email=alice", response.CodeValidation},
		{"missing", "/api/v1/public/tenant-discovery", response.CodeValidation},
		{"ambiguous", "/api/v1/public/tenant-discovery?email=alice%40corp.com&domain=corp.com", response.CodeValidation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
			var env response.ErrorEnvelope
			if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
				t.Fatal(err)
			}
			if env.Error.Code != tc.code {
				t.Fatalf("error = %#v, want %s", env.Error, tc.code)
			}
		})
	}
}
