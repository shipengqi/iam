package handler_test

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

func TestC1DiscoveryHasStandardTopLevelFields(t *testing.T) {
	r, _, _ := newOIDCRouter()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/t/t_1/.well-known/openid-configuration", nil))
	var doc map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 || doc["issuer"] != "https://auth.example.com/t/t_1" || doc["data"] != nil {
		t.Fatalf("nonstandard discovery: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestC1TokenErrorsAreOAuthObjects(t *testing.T) {
	r, _, _ := newOIDCRouter()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/oauth2/token", nil))
	var doc map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if w.Code != 400 || doc["error"] == nil || doc["data"] != nil || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("nonstandard token error: status=%d body=%s", w.Code, w.Body.String())
	}
}
