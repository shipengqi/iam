package handler_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// publicAdmission 返回一个已准入、携带给定租户配置的桩。
func publicAdmission(cfg domain.TenantConfig) tenantadmission.TenantAdmission {
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	return adm
}

func TestPublicConfigEndpoint(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaMode = "behavior"
	cfg.Auth.Features = map[string]bool{"passkey": true}
	cfg.Login.CaptchaAfter = 5
	router := handler.NewPublicRouter(publicAdmission(cfg), nil)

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
	if auth["captcha_mode"] != "behavior" || login["captcha_after"] != float64(5) || features["passkey"] != true {
		t.Fatalf("unexpected config: %v", data)
	}
}

// TestPublicConfigFailsClosedOnAdmissionUnavailable 守护「吞错返回默认策略」已删除：
// 准入失败必须 503，且响应体不得包含任何策略字段。
func TestPublicConfigFailsClosedOnAdmissionUnavailable(t *testing.T) {
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.UnavailableDenial())
	router := handler.NewPublicRouter(stub, nil)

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
	router := handler.NewPublicRouter(tenantadmission.NewStubAdmission(), nil)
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

// TestPublicAdmissionIsRequired 说明准入是构造必需依赖：nil 在装配期 panic，
// 不会退化成「返回默认策略」的只读路径。
func TestPublicAdmissionIsRequired(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("nil admission must panic at wiring time")
		}
	}()
	_ = handler.NewPublicRouter(nil, nil)
}
