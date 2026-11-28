package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type stubConfigReader struct{ cfg domain.TenantConfig }

func (s stubConfigReader) GetConfig(context.Context, string) (domain.TenantConfig, error) {
	return s.cfg, nil
}

func TestPublicConfigEndpoint(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaMode = "behavior"
	cfg.Auth.Features = map[string]bool{"passkey": true}
	cfg.Login.CaptchaAfter = 5
	router := handler.NewPublicRouter(stubConfigReader{cfg: cfg}, nil)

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

func TestPublicBrandingFallback(t *testing.T) {
	router := handler.NewPublicRouter(nil, nil)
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
