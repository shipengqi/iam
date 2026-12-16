package sdk_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/sdk"
)

// CORE-23 回归：BasicAuth 的 client_id/secret 必须按 RFC 6749 先 URL 编码，
// 与 auth-service 的 client_secret_basic 解析口径一致。
func TestHTTPIntrospectorEscapesBasicAuthCredentials(t *testing.T) {
	var gotUser, gotPass string
	var ok bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPass, ok = r.BasicAuth()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"data":{"allowed":true}}`))
	}))
	defer srv.Close()

	clientID := "resource server+/="
	secret := "s3cr+et/="
	i, err := sdk.NewHTTPIntrospector(srv.URL, nil,
		sdk.WithResourceServerCredentials("t1", clientID, secret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.Decide(context.Background(), sdk.IntrospectInput{
		Token: "jwt", Resource: "/r", Action: "get",
	}); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("missing basic auth header")
	}
	if gotUser != url.QueryEscape(clientID) || gotPass != url.QueryEscape(secret) {
		t.Fatalf("basic auth = %q:%q, want escaped %q:%q",
			gotUser, gotPass, url.QueryEscape(clientID), url.QueryEscape(secret))
	}
}

// CORE-23 回归：decider 为 nil 时中间件必须 fail-closed，而不是调用 nil 接口 panic。
func TestRequireNilDeciderFailsClosed(t *testing.T) {
	called := false
	handler := sdk.Require(nil, "get", nil, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/orders/42", nil)
	req.Header.Set("Authorization", "Bearer jwt")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable || called {
		t.Fatalf("status = %d, next called = %v", w.Code, called)
	}
}

// CORE-23 回归：中间件把 DPoP 证明与被保护请求的 htm/htu 一起转发给决策器。
func TestRequireForwardsDPoP(t *testing.T) {
	stub := &stubDecider{decision: sdk.Decision{Allowed: true}}
	handler := sdk.Require(stub, "", nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/orders/42", nil)
	req.Host = "api.example.com"
	req.Header.Set("Authorization", "Bearer jwt")
	req.Header.Set("DPoP", "dpop-proof-value")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d", w.Code)
	}
	if stub.input.DPoP != "dpop-proof-value" || stub.input.DPoPMethod != http.MethodPost {
		t.Fatalf("dpop input = %+v", stub.input)
	}
	if stub.input.DPoPURL != "https://api.example.com/api/v1/orders/42" {
		t.Fatalf("dpop url = %q", stub.input.DPoPURL)
	}

	// 无 DPoP 头时不伪造持有证明字段。
	plain := &stubDecider{decision: sdk.Decision{Allowed: true}}
	handler = sdk.Require(plain, "", nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req = httptest.NewRequest(http.MethodGet, "/api/v1/orders/42", nil)
	req.Header.Set("Authorization", "Bearer jwt")
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if plain.input.DPoP != "" || plain.input.DPoPMethod != "" || plain.input.DPoPURL != "" {
		t.Fatalf("plain request must not carry DPoP fields: %+v", plain.input)
	}
}

func TestPatternResourceHostQualified(t *testing.T) {
	cases := []struct {
		pattern string
		want    string
	}{
		{"GET /api/v1/orders/{id}", "/api/v1/orders/:id"},
		{"/api/v1/orders/{id}", "/api/v1/orders/:id"},
		{"GET example.com/api/v1/orders/{id}", "/api/v1/orders/:id"},
		{"example.com/api/v1/orders/{id}", "/api/v1/orders/:id"},
		{"GET /api/v1/orders/{id}/{$}", "/api/v1/orders/:id/"},
		{"example.com", ""},
		{"", ""},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/orders/42", nil)
		req.Pattern = tc.pattern
		if got := sdk.PatternResource(req); got != tc.want {
			t.Fatalf("pattern %q -> %q, want %q", tc.pattern, got, tc.want)
		}
	}
}

// countingListener 统计服务端接受的 TCP 连接数，用于验证错误响应体被 drain 后连接可复用。
type countingListener struct {
	net.Listener
	accepts atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	l.accepts.Add(1)
	return l.Listener.Accept()
}

func newCountingServer(t *testing.T, mux *http.ServeMux) (*httptest.Server, *countingListener) {
	t.Helper()
	srv := httptest.NewUnstartedServer(mux)
	listener := &countingListener{Listener: srv.Listener}
	srv.Listener = listener
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, listener
}

func discoveryMux(extra func(*http.ServeMux)) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		host := "http://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                host,
			"authorization_endpoint":                host + "/oauth2/authorize",
			"token_endpoint":                        host + "/oauth2/token",
			"jwks_uri":                              host + "/oauth2/jwks",
			"userinfo_endpoint":                     host + "/oauth2/userinfo",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	if extra != nil {
		extra(mux)
	}
	return mux
}

// CORE-23 回归：错误响应体必须被读完再关闭，否则连接无法复用。
func TestClientDrainsErrorBodiesAndReusesConnections(t *testing.T) {
	big := strings.Repeat("x", 16<<10)
	mux := discoveryMux(func(mux *http.ServeMux) {
		mux.HandleFunc("/oauth2/userinfo", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(big))
		})
		mux.HandleFunc("/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error": "invalid_grant", "error_description": big,
			})
		})
	})
	srv, listener := newCountingServer(t, mux)

	c, err := sdk.New(context.Background(), sdk.Config{
		Issuer: srv.URL, ClientID: "app1", ClientSecret: "secret",
		HTTPClient: &http.Client{Timeout: 5 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	baseline := listener.accepts.Load()
	for i := 0; i < 2; i++ {
		if _, err := c.Userinfo(context.Background(), "token"); err == nil {
			t.Fatal("500 userinfo must error")
		}
		if _, err := c.Refresh(context.Background(), "refresh"); err == nil {
			t.Fatal("400 token must error")
		}
	}
	if got := listener.accepts.Load(); got != baseline {
		t.Fatalf("accepted connections grew from %d to %d: error bodies were not drained", baseline, got)
	}
}

// CORE-23 回归：响应体解码必须有上限，超大响应不能无界读入内存。
func TestClientRejectsOversizedResponse(t *testing.T) {
	huge := `{"sub":"u1","padding":"` + strings.Repeat("a", 2<<20) + `"}`
	mux := discoveryMux(func(mux *http.ServeMux) {
		mux.HandleFunc("/oauth2/userinfo", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(huge))
		})
		mux.HandleFunc("/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(huge))
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, err := sdk.New(context.Background(), sdk.Config{Issuer: srv.URL, ClientID: "app1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Userinfo(context.Background(), "token"); err == nil {
		t.Fatal("oversized userinfo response must be rejected")
	}
	if _, err := c.Refresh(context.Background(), "refresh"); err == nil {
		t.Fatal("oversized token response must be rejected")
	}
}
