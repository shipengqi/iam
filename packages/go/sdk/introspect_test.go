package sdk_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iam-platform/iam/packages/go/sdk"
)

type introspectCall struct {
	body    map[string]any
	auth    string
	content string
	path    string
}

// recordingIntrospectServer 复刻 auth-service 的统一响应信封（response.OK/Fail）。
func recordingIntrospectServer(t *testing.T, calls *[]introspectCall, status int, payload any) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		*calls = append(*calls, introspectCall{body: body, auth: r.Header.Get("Authorization"), content: r.Header.Get("Content-Type"), path: r.URL.Path})
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(payload)
	}))
}

func successEnvelope(data any) map[string]any {
	return map[string]any{"success": true, "data": data, "message": "ok"}
}

func errorEnvelope(code string, details map[string]any) map[string]any {
	return map[string]any{"success": false, "error": map[string]any{"code": code, "message": "rejected", "details": details}}
}

// TestHTTPIntrospectorDelegatesDecision 证明请求体只带 token/资源/动作，
// 身份来自响应；策略拒绝和允许都是正常决策结果。
func TestHTTPIntrospectorDelegatesDecision(t *testing.T) {
	var calls []introspectCall
	srv := recordingIntrospectServer(t, &calls, http.StatusOK, successEnvelope(map[string]any{
		"allowed": true, "user_id": "u_from_token", "tenant_id": "t1",
		"roles": []string{"viewer"}, "policy_version": 7,
	}))
	defer srv.Close()

	i, err := sdk.NewHTTPIntrospector(srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := i.Decide(context.Background(), sdk.IntrospectInput{
		Token: "jwt", Resource: "/api/v1/orders/:id", Action: "GET", OrgID: "org1",
		Attrs: map[string]string{"env.remote_ip": "1.2.3.4"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !d.Allowed || d.UserID != "u_from_token" || d.TenantID != "t1" || d.PolicyVersion != 7 || len(d.Roles) != 1 {
		t.Fatalf("decision = %+v", d)
	}
	if len(calls) != 1 {
		t.Fatalf("calls = %d", len(calls))
	}
	call := calls[0]
	if call.auth != "Bearer jwt" || call.content != "application/json" || call.path != "/oauth2/authorize-check" {
		t.Fatalf("headers/path = %+v", call)
	}
	if call.body["token"] != "jwt" || call.body["resource"] != "/api/v1/orders/:id" || call.body["action"] != "get" || call.body["org_id"] != "org1" {
		t.Fatalf("body = %+v", call.body)
	}
	attrs, _ := call.body["attrs"].(map[string]any)
	if attrs["env.remote_ip"] != "1.2.3.4" {
		t.Fatalf("attrs = %+v", call.body["attrs"])
	}
	if _, exists := call.body["user_id"]; exists {
		t.Fatal("request body must not carry user_id")
	}
}

// TestHTTPIntrospectorDecisionSemantics 覆盖策略拒绝、认证失败与系统不可用三种结论。
func TestHTTPIntrospectorDecisionSemantics(t *testing.T) {
	t.Run("policy deny is a clean false", func(t *testing.T) {
		var calls []introspectCall
		srv := recordingIntrospectServer(t, &calls, http.StatusOK, successEnvelope(map[string]any{"allowed": false}))
		defer srv.Close()
		i, _ := sdk.NewHTTPIntrospector(srv.URL, nil)
		d, err := i.Decide(context.Background(), sdk.IntrospectInput{Token: "jwt", Resource: "/r", Action: "GET"})
		if err != nil || d.Allowed || d.ErrorCode != "" {
			t.Fatalf("policy deny = %+v / %v", d, err)
		}
	})

	t.Run("auth failure carries server code without error", func(t *testing.T) {
		var calls []introspectCall
		srv := recordingIntrospectServer(t, &calls, http.StatusUnauthorized,
			errorEnvelope("UNAUTHORIZED", map[string]any{"error_code": "TOKEN_EXPIRED"}))
		defer srv.Close()
		i, _ := sdk.NewHTTPIntrospector(srv.URL, nil)
		d, err := i.Decide(context.Background(), sdk.IntrospectInput{Token: "expired", Resource: "/r", Action: "get"})
		if err != nil || d.ErrorCode != "TOKEN_EXPIRED" {
			t.Fatalf("auth failure = %+v / %v", d, err)
		}
	})

	t.Run("unavailable is an error, never a decision", func(t *testing.T) {
		var calls []introspectCall
		srv := recordingIntrospectServer(t, &calls, http.StatusServiceUnavailable,
			errorEnvelope("STATE_UNAVAILABLE", nil))
		defer srv.Close()
		i, _ := sdk.NewHTTPIntrospector(srv.URL, nil)
		d, err := i.Decide(context.Background(), sdk.IntrospectInput{Token: "jwt", Resource: "/r", Action: "get"})
		if err == nil || d.Allowed {
			t.Fatalf("unavailable must fail closed: %+v / %v", d, err)
		}
	})

	t.Run("transport failure is an error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		url := srv.URL
		srv.Close()
		i, _ := sdk.NewHTTPIntrospector(url, nil)
		if _, err := i.Decide(context.Background(), sdk.IntrospectInput{Token: "jwt", Resource: "/r", Action: "get"}); err == nil {
			t.Fatal("transport failure must be an error")
		}
	})
}

// TestHTTPIntrospectorValidation 缺参数不发起 HTTP 调用。
func TestHTTPIntrospectorValidation(t *testing.T) {
	var calls []introspectCall
	srv := recordingIntrospectServer(t, &calls, http.StatusOK, successEnvelope(map[string]any{"allowed": true}))
	defer srv.Close()
	i, _ := sdk.NewHTTPIntrospector(srv.URL, nil)
	d, err := i.Decide(context.Background(), sdk.IntrospectInput{Token: "", Resource: "/r", Action: "get"})
	if err != nil || d.ErrorCode != "VALIDATION_ERROR" || len(calls) != 0 {
		t.Fatalf("validation = %+v / %v, calls = %d", d, err, len(calls))
	}
}

// TestNewHTTPIntrospectorRejectsInvalidBase 不接受空/非法基址，避免拼出错误端点。
func TestNewHTTPIntrospectorRejectsInvalidBase(t *testing.T) {
	for _, base := range []string{"", "  ", "not a url"} {
		if _, err := sdk.NewHTTPIntrospector(base, nil); err == nil {
			t.Fatalf("base %q must be rejected", base)
		}
	}
}

// TestHTTPIntrospectorBodyWireIsCanonical 请求体字段名是契约的一部分。
func TestHTTPIntrospectorBodyWireIsCanonical(t *testing.T) {
	var raw bytes.Buffer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = raw.ReadFrom(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"data":{"allowed":true}}`))
	}))
	defer srv.Close()
	i, _ := sdk.NewHTTPIntrospector(srv.URL+"/", nil)
	if _, err := i.Decide(context.Background(), sdk.IntrospectInput{Token: "jwt", Resource: "/r", Action: "get"}); err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(raw.Bytes(), &wire); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"token", "resource", "action"} {
		if _, ok := wire[key]; !ok {
			t.Fatalf("wire missing %q: %s", key, raw.String())
		}
	}
}
