package configwire

import (
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

// structPaths 把领域结构的 json wire 形状展开成点分路径集合。
// 内嵌结构与非时间的值结构都递归展开；这是契约漂移测试的对照面。
func structPaths(typ reflect.Type, prefix string) map[string]bool {
	out := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		// 内嵌且没有 json 名的字段（如 mail.Brand）不引入路径层级。
		if field.Anonymous && name == "" {
			child := field.Type
			for child.Kind() == reflect.Pointer {
				child = child.Elem()
			}
			for nested := range structPaths(child, prefix) {
				out[nested] = true
			}
			continue
		}
		if name == "" || name == "-" {
			continue
		}
		path := name
		if prefix != "" {
			path = prefix + "." + name
		}
		child := field.Type
		for child.Kind() == reflect.Pointer {
			child = child.Elem()
		}
		out[path] = true
		if child.Kind() == reflect.Struct && child.PkgPath() != "time" {
			for nested := range structPaths(child, path) {
				out[nested] = true
			}
		}
	}
	return out
}

func contractPaths(fields []Field, prefix string, required map[string]bool) map[string]bool {
	out := map[string]bool{}
	for _, field := range fields {
		path := field.Name
		if prefix != "" {
			path = prefix + "." + field.Name
		}
		if len(field.Children) == 0 {
			out[path] = true
			if field.Required && required != nil {
				required[path] = true
			}
			continue
		}
		out[path] = true
		if field.Required && required != nil {
			required[path] = true
		}
		for nested := range contractPaths(field.Children, path, required) {
			out[nested] = true
		}
	}
	return out
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func samePaths(t *testing.T, want, got map[string]bool) {
	t.Helper()
	if len(want) != len(got) {
		t.Fatalf("paths differ:\nwant %v\ngot  %v", sortedKeys(want), sortedKeys(got))
	}
	for path := range want {
		if !got[path] {
			t.Errorf("missing contract path %q (want %v, got %v)", path, sortedKeys(want), sortedKeys(got))
		}
	}
}

// TestTenantConfigContractMatchesDomainShape 防止给领域结构加字段却不决定它的
// wire 语义：必填、可选、拒绝三种结果必须显式选一个。
func TestTenantConfigContractMatchesDomainShape(t *testing.T) {
	want := structPaths(reflect.TypeFor[domain.TenantConfig](), "")
	got := contractPaths(tenantConfigFields, "", nil)
	samePaths(t, want, got)
}

// 必填集合是显式快照，不从 json tag 派生。
// 给 TenantConfig 加字段不会改变这份快照，也就不会静默改变线上必填契约。
func TestTenantConfigRequiredFieldsAreExplicit(t *testing.T) {
	required := map[string]bool{}
	contractPaths(tenantConfigFields, "", required)
	want := []string{
		"auth", "auth.allow_register", "auth.captcha_behavior_enabled", "auth.captcha_image_enabled",
		"auth.password_grant", "auth.require_mfa", "auth.require_verified_email", "auth.sso_enabled",
		"auth.sso_session_ttl", "login", "login.absolute_timeout_minutes", "login.backoff_factor",
		"login.behavior_captcha_after",
		"login.idle_timeout_minutes", "login.lock_minutes", "login.max_failures", "login.max_sessions",
		"login.mfa_challenge_max_attempts", "login.mfa_challenge_ttl_seconds", "login.session_policy",
		"password", "password.check_leaked", "password.max_length", "password.min_length",
		"password.require_digit", "password.require_lower", "password.require_symbol",
		"password.require_upper", "password.reset_token_ttl_minutes",
	}
	if got := sortedKeys(required); !reflect.DeepEqual(got, want) {
		t.Fatalf("required fields changed:\nwant %v\ngot  %v", want, got)
	}
}

func TestBrandingContractMatchesModuleShape(t *testing.T) {
	want := structPaths(reflect.TypeFor[tenantbranding.Config](), "")
	got := contractPaths(brandingFields("t1"), "", nil)
	samePaths(t, want, got)
}

// 三条写路径的失败都必须收敛成同一个错误形状。
func TestWireErrorsShareOneShape(t *testing.T) {
	_, err := DecodeTenantConfig([]byte(`{"auth":{},"password":{},"login":{}}`))
	cases := []struct {
		name string
		err  error
	}{
		{"missing required field", err},
		{"unknown field", func() error { _, err := DecodeTenantConfig([]byte(`{"surprise":1}`)); return err }()},
		{"wrong type", func() error {
			_, err := DecodeTenantConfig([]byte(`{"auth":{"sso_enabled":"false"},"password":{},"login":{}}`))
			return err
		}()},
		{"empty body", func() error { _, err := ReadBody(strings.NewReader("")); return err }()},
		{"branding unknown", func() error { _, _, err := DecodeBrandingDraft("t1", []byte(`{"surprise":1}`)); return err }()},
		{"branding bad color", func() error { _, _, err := DecodeBrandingDraft("t1", []byte(`{"primaryColor":"red"}`)); return err }()},
		{"branding bad locale tag", func() error { _, _, err := DecodeBrandingDraft("t1", []byte(`{"locale":["中文"]}`)); return err }()},
		{"branding duplicate locale", func() error {
			_, _, err := DecodeBrandingDraft("t1", []byte(`{"locale":["zh-CN","zh-cn"]}`))
			return err
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var apiErr *response.APIError
			if !errors.As(tc.err, &apiErr) {
				t.Fatalf("err = %v, want *response.APIError", tc.err)
			}
			if apiErr.Code != response.CodeValidation || apiErr.Message != "invalid request" {
				t.Fatalf("code/message = %s/%q", apiErr.Code, apiErr.Message)
			}
			details, ok := apiErr.Details.(map[string]string)
			if !ok || len(details) != 2 || details["field"] == "" || details["reason"] == "" {
				t.Fatalf("details = %#v, want exactly {field, reason}", apiErr.Details)
			}
		})
	}
}

// ReadBody 是策略与品牌两条 wire 路径的共同入口，必须自己实施 1 MiB 上限，
// 不能因为调用方忘了套中间件就把整个请求读进内存（ADMIN-12）。
func TestReadBodyEnforcesLimit(t *testing.T) {
	raw, err := ReadBody(strings.NewReader(strings.Repeat("a", httpmiddleware.MaxJSONBodyBytes)))
	if err != nil {
		t.Fatalf("body at limit must be accepted: %v", err)
	}
	if len(raw) != httpmiddleware.MaxJSONBodyBytes {
		t.Fatalf("read %d bytes, want %d", len(raw), httpmiddleware.MaxJSONBodyBytes)
	}

	_, err = ReadBody(strings.NewReader(strings.Repeat("a", httpmiddleware.MaxJSONBodyBytes+1)))
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("err = %v, want *response.APIError", err)
	}
	details, ok := apiErr.Details.(map[string]string)
	if apiErr.Code != response.CodeValidation || !ok || details["field"] != "body" || details["reason"] != "request body too large" {
		t.Fatalf("error = %+v details=%#v", apiErr, apiErr.Details)
	}
}

func TestDecodeTenantConfigKeepsExplicitFalseAndZero(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.RequireVerifiedEmail = false
	cfg.Login.BehaviorCaptchaAfter = 0
	raw, _ := json.Marshal(cfg)
	got, err := DecodeTenantConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Auth.RequireVerifiedEmail || got.Login.BehaviorCaptchaAfter != 0 {
		t.Fatalf("explicit values lost: %+v", got)
	}
	for _, raw := range []string{
		`{"password":{},"login":{}}`,
		`{"auth":null,"password":{},"login":{}}`,
		`{"auth":{"sso_enabled":null},"password":{},"login":{}}`,
	} {
		if _, err := DecodeTenantConfig([]byte(raw)); err == nil {
			t.Errorf("body %s must be rejected", raw)
		}
	}
	// 可选字段仍然可省略。
	if _, err := DecodeTenantConfig([]byte(`{"auth":{"sso_enabled":false,"sso_session_ttl":43200,"allow_register":true,"require_mfa":false,"require_verified_email":true,"password_grant":false,"captcha_image_enabled":false,"captcha_behavior_enabled":true},"password":{"min_length":8,"max_length":128,"require_upper":true,"require_lower":true,"require_digit":true,"require_symbol":true,"check_leaked":true,"reset_token_ttl_minutes":15},"login":{"behavior_captcha_after":3,"max_failures":5,"lock_minutes":15,"backoff_factor":2,"mfa_challenge_ttl_seconds":300,"mfa_challenge_max_attempts":5,"session_policy":"multi","max_sessions":10,"idle_timeout_minutes":0,"absolute_timeout_minutes":0}}`)); err != nil {
		t.Fatalf("omitted optional fields must be accepted: %v", err)
	}
}

func TestDecodeBrandingDraftPreservesModuleRules(t *testing.T) {
	cfg, normalized, err := DecodeBrandingDraft("t1", []byte(`{"tenantId":"t1","productName":"Acme","primaryColor":"#AABBCC","logoUrl":"/logo.svg","locale":["zh-CN"],"login":{"showRegister":false}}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProductName != "Acme" || cfg.PrimaryColor != "#AABBCC" || cfg.Login == nil || cfg.Login.ShowRegister == nil || *cfg.Login.ShowRegister {
		t.Fatalf("config = %+v", cfg)
	}
	if !strings.Contains(normalized, `"showRegister":false`) {
		t.Fatalf("normalized = %s", normalized)
	}
	for _, body := range []string{
		`{"surprise":1}`, `{"primaryColor":"red"}`, `{"logoUrl":"javascript:alert(1)"}`,
		`{"logoUrl":"//evil.example/x.png"}`, `{"tenantId":"t2"}`, `{"productName":42}`,
		`{"login":{"showBanner":true}}`, `{"login":{"showRegister":"yes"}}`, `{"locale":[""]}`,
		`{"login":{"copy":{"zh-CN":{"title":"x"}}}}`, `{"login":{"copy":{"zh CN":{"headline":"x"}}}}`,
		`{"login":{"copy":{"zh-CN":"欢迎回到"}}}`, `{"login":{"copy":{"zh-CN":{"headline":42}}}}`,
		`{"login":{"copy":{"zh-CN":{"headline":"` + strings.Repeat("长", maxHeadlineRune+1) + `"}}}}`,
		`{"login":{"copy":{"zh-CN":{"desc":"` + strings.Repeat("长", maxDescRune+1) + `"}}}}`,
	} {
		if _, _, err := DecodeBrandingDraft("t1", []byte(body)); err == nil {
			t.Errorf("body %s must be rejected", body)
		}
	}
}

// TestDecodeBrandingCopyIsLocaleKeyed 固定标语契约：语言标签做键、逐字段可选、
// 路径精确到出错的字段，避免管理员看到笼统的「配置非法」。
func TestDecodeBrandingCopyIsLocaleKeyed(t *testing.T) {
	cfg, normalized, err := DecodeBrandingDraft("t1",
		[]byte(`{"login":{"copy":{"zh-CN":{"headline":"欢迎回到\n你的工作空间","desc":"一次登录。"},"en-US":{"headline":"Welcome back"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Login == nil || len(cfg.Login.Copy) != 2 {
		t.Fatalf("copy = %+v", cfg.Login)
	}
	if cfg.Login.Copy["zh-CN"].Headline != "欢迎回到\n你的工作空间" {
		t.Fatalf("headline lost newline: %+v", cfg.Login.Copy["zh-CN"])
	}
	if cfg.Login.Copy["en-US"].Desc != "" {
		t.Fatalf("missing desc must stay empty: %+v", cfg.Login.Copy["en-US"])
	}
	if !strings.Contains(normalized, `"copy"`) {
		t.Fatalf("normalized = %s", normalized)
	}

	_, _, err = DecodeBrandingDraft("t1", []byte(`{"login":{"copy":{"zh-CN":{"title":"x"}}}}`))
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error must be a validation error: %v", err)
	}
	if details, ok := apiErr.Details.(map[string]string); !ok || details["field"] != "login.copy.zh-CN.title" {
		t.Fatalf("error must point at the offending field: %v", apiErr.Details)
	}
}
