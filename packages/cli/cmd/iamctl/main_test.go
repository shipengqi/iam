package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAPICall(t *testing.T) {
	var gotMethod, gotPath, gotTenant string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotTenant = r.Header.Get("X-Tenant-ID")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]string{"id": "t_1"}})
	}))
	defer srv.Close()

	serverURL = srv.URL
	tenantID = "t_test"
	if err := apiCall("GET", "/api/v1/tenants/t_1", nil); err != nil {
		t.Fatal(err)
	}
	if gotMethod != "GET" || gotPath != "/api/v1/tenants/t_1" || gotTenant != "t_test" {
		t.Fatalf("method=%s path=%s tenant=%s", gotMethod, gotPath, gotTenant)
	}
}

func TestAPICallSendsAuthorizationHeader(t *testing.T) {
	oldToken := token
	t.Cleanup(func() { token = oldToken })
	token = "flag-token"
	t.Setenv("IAM_TOKEN", "env-token")

	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	}))
	defer srv.Close()

	serverURL = srv.URL
	if err := apiCall("GET", "/api/v1/tenants", nil); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer flag-token" {
		t.Fatalf("Authorization = %q, want flag token to take precedence over IAM_TOKEN", gotAuth)
	}
}

func TestAPICallUsesIAMTokenEnv(t *testing.T) {
	oldToken := token
	t.Cleanup(func() { token = oldToken })
	token = ""
	t.Setenv("IAM_TOKEN", "env-token")

	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	}))
	defer srv.Close()

	serverURL = srv.URL
	if err := apiCall("GET", "/api/v1/tenants", nil); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer env-token" {
		t.Fatalf("Authorization = %q, want IAM_TOKEN", gotAuth)
	}
}

func TestAPICallWithBody(t *testing.T) {
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	}))
	defer srv.Close()

	serverURL = srv.URL
	tenantID = ""
	if err := apiCall("POST", "/api/v1/tenants", map[string]string{"code": "acme", "name": "Acme"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotBody, "acme") {
		t.Fatalf("body = %s", gotBody)
	}
}

func TestAPICallHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"success":false}`))
	}))
	defer srv.Close()

	serverURL = srv.URL
	if err := apiCall("GET", "/api/v1/tenants/missing", nil); err == nil {
		t.Fatal("HTTP 400 should return error")
	}
}

func TestCommandsStructure(t *testing.T) {
	if tenantCmd().Use != "tenant" || orgCmd().Use != "org" || userCmd().Use != "user" {
		t.Fatal("command names wrong")
	}
	if len(tenantCmd().Commands()) < 4 {
		t.Fatal("tenant command missing subcommands")
	}
}
