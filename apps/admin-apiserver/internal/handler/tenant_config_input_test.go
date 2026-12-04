package handler_test

import (
	"encoding/json"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"net/http"
	"testing"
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
		for _, field := range []struct{ section, name string }{{"login", "captcha_after"}, {"auth", "require_verified_email"}, {"password", "require_upper"}} {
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
		cfg.Login.CaptchaAfter = 0
		cfg.Auth.RequireVerifiedEmail = false
		data, _ := json.Marshal(cfg)
		w = doJSON(t, r, "PUT", path, string(data), id)
		if w.Code != http.StatusOK {
			t.Fatalf("explicit disabling must work: %d %s", w.Code, w.Body.String())
		}
	}
}
