package handler_test

import (
	"net/http"
	"testing"
)

// 守卫：IdP 创建的 key 唯一性由 service 校验；仓储的静默覆盖不再暴露为 201。
func TestIdPCreateRejectsDuplicateKey(t *testing.T) {
	router, _, _ := newFederationConfigRouter(t)
	body := `{"key":"corp","type":"oidc","name":"Corp","config":` + oidcTestConfig + `}`
	if w := federationRequest(router, http.MethodPost, "/api/v1/identity-providers", body); w.Code != http.StatusCreated {
		t.Fatalf("first create: status=%d body=%s", w.Code, w.Body.String())
	}
	w := federationRequest(router, http.MethodPost, "/api/v1/identity-providers", body)
	if w.Code != http.StatusConflict {
		t.Fatalf("duplicate key: status=%d want 409 body=%s", w.Code, w.Body.String())
	}
}
