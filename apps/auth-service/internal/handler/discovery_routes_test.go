package handler_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestTenantDiscoveryIntrospectionEndpointIsMounted(t *testing.T) {
	router, _, _ := newOIDCRouter()
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/t/t_1/.well-known/openid-configuration", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("discovery HTTP %d", w.Code)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	var endpoint string
	if err := json.Unmarshal(document["introspection_endpoint"], &endpoint); err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, parsed.Path, strings.NewReader(`{"token":"invalid","resource":"/api/v1/users","action":"GET"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("advertised introspection endpoint HTTP %d, want authenticated endpoint (401)", w.Code)
	}
}
