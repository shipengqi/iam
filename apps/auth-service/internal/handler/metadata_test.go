package handler_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// metadataDoc 读取一份元数据文档。
func metadataDoc(t *testing.T, r http.Handler, path string) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("%s status = %d", path, w.Code)
	}
	var doc map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatalf("%s body: %v", path, err)
	}
	return doc
}

// TestAuthorizationServerMetadataMatchesDiscovery 守 RFC 8414 与 OIDC Discovery
// 的共有字段一致：两份文档只允许在 OIDC 专有字段上不同。
func TestAuthorizationServerMetadataMatchesDiscovery(t *testing.T) {
	r, _, _ := newOIDCRouter()
	oidcDoc := metadataDoc(t, r, "/.well-known/openid-configuration")
	asDoc := metadataDoc(t, r, "/.well-known/oauth-authorization-server")

	for key, want := range asDoc {
		got, ok := oidcDoc[key]
		if !ok {
			t.Fatalf("discovery is missing %q declared by AS metadata", key)
		}
		if !sameJSON(got, want) {
			t.Fatalf("%s differs: discovery=%v as=%v", key, got, want)
		}
	}
	for _, key := range []string{"id_token_signing_alg_values_supported", "claims_supported",
		"subject_types_supported", "end_session_endpoint", "backchannel_logout_supported"} {
		if _, ok := asDoc[key]; ok {
			t.Fatalf("RFC 8414 document must not carry OIDC-only field %q", key)
		}
	}
	// PAR 必须出现在两份文档里：客户端靠它发现推送端点。
	if asDoc["pushed_authorization_request_endpoint"] == nil {
		t.Fatal("AS metadata missing pushed_authorization_request_endpoint")
	}
}

// TestMetadataEndpointsShareIssuerOrigin 守 F-1：per-tenant 文档里所有端点
// 必须与 issuer 同源。混用根 issuer 会让客户端按文档拼出 404 或跨租户地址。
func TestMetadataEndpointsShareIssuerOrigin(t *testing.T) {
	r, _, _ := newOIDCRouter()
	for _, path := range []string{
		"/t/t_1/.well-known/openid-configuration",
		"/t/t_1/.well-known/oauth-authorization-server",
	} {
		doc := metadataDoc(t, r, path)
		issuer, _ := doc["issuer"].(string)
		if issuer == "" {
			t.Fatalf("%s: missing issuer", path)
		}
		for key, value := range doc {
			if !strings.HasSuffix(key, "_endpoint") && key != "jwks_uri" {
				continue
			}
			endpoint, ok := value.(string)
			if !ok {
				continue
			}
			if !strings.HasPrefix(endpoint, issuer+"/") {
				t.Fatalf("%s: %s = %q is not under issuer %q", path, key, endpoint, issuer)
			}
		}
	}
}

// TestPerTenantRevocationAndEndSessionReachable 守 F-1 的路由侧：文档里 per-tenant
// 的 revoke / end_session 地址必须真实存在，否则按文档拼接的 URL 会 404。
func TestPerTenantRevocationAndEndSessionReachable(t *testing.T) {
	r, _, _ := newOIDCRouter()
	for _, tc := range []struct{ method, path string }{
		{"POST", "/t/t_1/oauth2/revoke"},
		{"GET", "/t/t_1/oauth2/end_session"},
		{"POST", "/t/t_1/oauth2/end_session"},
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path+"?"+url.Values{"token": {"garbage"}}.Encode(), nil)
		r.ServeHTTP(w, req)
		if w.Code == http.StatusNotFound {
			t.Fatalf("%s %s is not routed", tc.method, tc.path)
		}
	}
}

// sameJSON 比较两份解码后的 JSON 值（数组/对象/标量）。
func sameJSON(a, b any) bool {
	left, errA := json.Marshal(a)
	right, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	return string(left) == string(right)
}
