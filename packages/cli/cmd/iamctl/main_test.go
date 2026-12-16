package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spf13/cobra"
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

func TestCommandsEscapePathIDs(t *testing.T) {
	oldServer, oldTenant := serverURL, tenantID
	t.Cleanup(func() { serverURL, tenantID = oldServer, oldTenant })
	tenantID = ""

	cases := []struct {
		name string
		cmd  func() *cobra.Command
		args []string
		want string
	}{
		{"tenant get", tenantCmd, []string{"get", "t/1 2"}, "/api/v1/tenants/t%2F1%202"},
		{"tenant config", tenantCmd, []string{"config", "t?1"}, "/api/v1/tenants/t%3F1/config"},
		{"tenant delete", tenantCmd, []string{"delete", "t#1"}, "/api/v1/tenants/t%231"},
		{"org move", orgCmd, []string{"move", "o/1"}, "/api/v1/orgs/o%2F1/move"},
		{"org tree", orgCmd, []string{"tree", "o?1"}, "/api/v1/orgs/o%3F1/descendants"},
		{"user status", userCmd, []string{"status", "u/1", "--value", "suspended"}, "/api/v1/users/u%2F1/status"},
		{"user get", userCmd, []string{"get", "u#1"}, "/api/v1/users/u%231"},
		{"user delete", userCmd, []string{"delete", "u/1"}, "/api/v1/users/u%2F1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath = r.URL.EscapedPath()
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
			}))
			defer srv.Close()
			serverURL = srv.URL

			cmd := tc.cmd()
			cmd.SetArgs(tc.args)
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			if err := cmd.Execute(); err != nil {
				t.Fatalf("execute: %v", err)
			}
			if gotPath != tc.want {
				t.Fatalf("escaped path = %q, want %q", gotPath, tc.want)
			}
		})
	}
}

func TestUserCreateDoesNotAcceptPasswordFlag(t *testing.T) {
	create, _, err := userCmd().Find([]string{"create"})
	if err != nil {
		t.Fatal(err)
	}
	if create.Flags().Lookup("password") != nil {
		t.Fatal("user create must not accept a --password CLI flag")
	}
	if create.Flags().Lookup("password-stdin") == nil {
		t.Fatal("user create must expose --password-stdin")
	}
}

func runUserCreate(t *testing.T, stdin io.Reader, args ...string) (string, error) {
	t.Helper()
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	}))
	defer srv.Close()
	oldServer, oldTenant := serverURL, tenantID
	t.Cleanup(func() { serverURL, tenantID = oldServer, oldTenant })
	serverURL = srv.URL
	tenantID = ""

	cmd := userCmd()
	cmd.SetArgs(append([]string{"create"}, args...))
	cmd.SetIn(stdin)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	return gotBody, err
}

func TestUserCreatePasswordFromStdin(t *testing.T) {
	t.Setenv(passwordEnv, "")
	body, err := runUserCreate(t, strings.NewReader("s3cret pw\n"), "--password-stdin", "--email", "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["password"] != "s3cret pw" {
		t.Fatalf("password = %q", payload["password"])
	}
}

func TestUserCreatePasswordFromEnv(t *testing.T) {
	t.Setenv(passwordEnv, "env-pw")
	body, err := runUserCreate(t, strings.NewReader(""), "--email", "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["password"] != "env-pw" {
		t.Fatalf("password = %q", payload["password"])
	}
}

func TestUserCreatePasswordRequiredNonInteractive(t *testing.T) {
	t.Setenv(passwordEnv, "")
	_, err := runUserCreate(t, strings.NewReader(""), "--email", "a@example.com")
	if err == nil || !strings.Contains(err.Error(), "password required") {
		t.Fatalf("err = %v, want password required", err)
	}
}

func TestUserCreateEmptyStdinPassword(t *testing.T) {
	t.Setenv(passwordEnv, "")
	_, err := runUserCreate(t, strings.NewReader("\n"), "--password-stdin")
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("err = %v, want empty password error", err)
	}
}
