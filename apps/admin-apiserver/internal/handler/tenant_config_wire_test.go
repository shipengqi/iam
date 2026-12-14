package handler_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestPolicyPUTRejectsOmittedAndNullProtectionFields(t *testing.T) {
	r := newTestRouter()
	data, _ := json.Marshal(map[string]string{"code": "acme", "name": "Acme"})
	w := doJSON(t, r, "POST", "/api/v1/tenants", string(data), "")
	var created response.Envelope
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	id := created.Data.(map[string]any)["id"].(string)
	for _, path := range []string{"/api/v1/tenants/" + id + "/config", "/api/v1/tenants/me/config"} {
		for _, field := range []struct{ section, name string }{{"login", "behavior_captcha_after"}, {"auth", "require_verified_email"}, {"password", "require_upper"}} {
			for _, null := range []bool{false, true} {
				cfg := domain.DefaultTenantConfig()
				data, _ := json.Marshal(cfg)
				var input map[string]map[string]any
				_ = json.Unmarshal(data, &input)
				if null {
					input[field.section][field.name] = nil
				} else {
					delete(input[field.section], field.name)
				}
				data, _ = json.Marshal(input)
				w = doJSON(t, r, "PUT", path, string(data), id)
				if w.Code != http.StatusBadRequest {
					t.Fatalf("%s missing/null %s: %d %s", path, field.name, w.Code, w.Body.String())
				}
			}
		}
		cfg := domain.DefaultTenantConfig()
		cfg.Login.BehaviorCaptchaAfter = 0
		cfg.Auth.RequireVerifiedEmail = false
		data, _ := json.Marshal(cfg)
		w = doJSON(t, r, "PUT", path, string(data), id)
		if w.Code != http.StatusOK {
			t.Fatalf("explicit disabling must work: %d %s", w.Code, w.Body.String())
		}
	}
}

// 全量策略、品牌草稿与通用 JSON 绑定三条路径对客户端呈现同一个错误形状。
func TestAdminWireFailuresShareErrorEnvelope(t *testing.T) {
	r := newTestRouter()
	for _, tc := range []struct {
		name string
		body string
		call func(string) *httptest.ResponseRecorder
	}{
		{"policy", `{"surprise":1}`, func(body string) *httptest.ResponseRecorder {
			return doJSON(t, r, "PUT", "/api/v1/tenants/me/config", body, "t-test")
		}},
		{"branding", `{"surprise":1}`, func(body string) *httptest.ResponseRecorder {
			return brandingRequest(brandingRouter(), http.MethodPut, "/api/v1/tenants/me/branding", body, true)
		}},
		{"generic", `{"code":`, func(body string) *httptest.ResponseRecorder {
			return doJSON(t, r, "POST", "/api/v1/tenants", body, "")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.call(tc.body)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
			}
			var envelope response.ErrorEnvelope
			if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
				t.Fatal(err)
			}
			if envelope.Error.Code != response.CodeValidation || envelope.Error.Message != "invalid request" {
				t.Fatalf("error = %+v", envelope.Error)
			}
			details, ok := envelope.Error.Details.(map[string]any)
			if !ok || details["field"] == nil || details["reason"] == nil || len(details) != 2 {
				t.Fatalf("details = %#v, want exactly {field, reason}", envelope.Error.Details)
			}
		})
	}
}

// 全量策略、品牌草稿与通用 JSON 三条路径都必须拒绝超过 1 MiB 的请求体，
// 并且沿用管理面同一种 400 错误形状（ADMIN-12）。
func TestAdminWireRejectsOversizedBody(t *testing.T) {
	// 经生产同款 CombinedRouter 进入，覆盖全局中间件与解码入口各一次上限包装。
	r := handler.NewCombinedRouter(newTestRouter(), nil)
	oversized := `{"pad":"` + strings.Repeat("x", httpmiddleware.MaxJSONBodyBytes) + `"}`
	for _, tc := range []struct {
		name string
		call func(string) *httptest.ResponseRecorder
	}{
		{"policy", func(body string) *httptest.ResponseRecorder {
			return doJSON(t, r, "PUT", "/api/v1/tenants/me/config", body, "t-test")
		}},
		{"branding", func(body string) *httptest.ResponseRecorder {
			return brandingRequest(handler.NewCombinedRouter(brandingRouter(), nil), http.MethodPut, "/api/v1/tenants/me/branding", body, true)
		}},
		{"generic", func(body string) *httptest.ResponseRecorder {
			return doJSON(t, r, "POST", "/api/v1/tenants", body, "")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.call(oversized)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
			}
			var envelope response.ErrorEnvelope
			if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
				t.Fatal(err)
			}
			if envelope.Error.Code != response.CodeValidation || envelope.Error.Message != "invalid request" {
				t.Fatalf("error = %+v", envelope.Error)
			}
			details, ok := envelope.Error.Details.(map[string]any)
			if !ok || details["field"] != "body" || details["reason"] != "request body too large" {
				t.Fatalf("details = %#v, want body/request body too large", envelope.Error.Details)
			}
		})
	}
}
