package sdk_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	authpb "github.com/iam-platform/iam/packages/go/proto"
	"github.com/iam-platform/iam/packages/go/sdk"
	"google.golang.org/grpc"
)

type stubDecider struct {
	decision sdk.Decision
	err      error
	input    sdk.IntrospectInput
	calls    int
}

func (s *stubDecider) Decide(_ context.Context, in sdk.IntrospectInput) (sdk.Decision, error) {
	s.calls++
	s.input = in
	return s.decision, s.err
}

type okAuthRPC struct{}

func (okAuthRPC) Authorize(context.Context, *authpb.AuthorizeRequest, ...grpc.CallOption) (*authpb.AuthorizeResponse, error) {
	return &authpb.AuthorizeResponse{Allowed: true, UserId: "u1"}, nil
}
func (okAuthRPC) ValidateToken(context.Context, *authpb.ValidateTokenRequest, ...grpc.CallOption) (*authpb.ValidateTokenResponse, error) {
	return &authpb.ValidateTokenResponse{}, nil
}

func middlewareRequest(t *testing.T, decider sdk.Decider, header string) (*httptest.ResponseRecorder, *stubDecider) {
	t.Helper()
	stub, _ := decider.(*stubDecider)
	handler := sdk.Require(decider, "", func(*http.Request) string { return "/api/v1/orders/:id" }, sdk.DefaultAttrs)(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			decision, ok := sdk.DecisionFromContext(r.Context())
			if !ok {
				t.Error("decision must be in context")
			}
			w.WriteHeader(http.StatusNoContent)
			_, _ = w.Write([]byte(decision.UserID))
		}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/orders/42", nil)
	if header != "" {
		req.Header.Set("Authorization", header)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w, stub
}

// TestRequireFailClosed 无 token / 认证失败 / 策略拒绝 / 决策不可用都不得调用 next。
func TestRequireFailClosed(t *testing.T) {
	t.Run("missing bearer", func(t *testing.T) {
		stub := &stubDecider{decision: sdk.Decision{Allowed: true}}
		w, _ := middlewareRequest(t, stub, "")
		if w.Code != http.StatusUnauthorized || stub.calls != 0 {
			t.Fatalf("status = %d, calls = %d", w.Code, stub.calls)
		}
		if w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatal("missing WWW-Authenticate")
		}
	})

	t.Run("other auth scheme is not accepted", func(t *testing.T) {
		stub := &stubDecider{decision: sdk.Decision{Allowed: true}}
		w, _ := middlewareRequest(t, stub, "Basic dXNlcjpwYXNz")
		if w.Code != http.StatusUnauthorized || stub.calls != 0 {
			t.Fatalf("status = %d, calls = %d", w.Code, stub.calls)
		}
	})

	t.Run("authentication failure is 401", func(t *testing.T) {
		stub := &stubDecider{decision: sdk.Decision{ErrorCode: "TOKEN_EXPIRED"}}
		w, _ := middlewareRequest(t, stub, "Bearer expired")
		if w.Code != http.StatusUnauthorized || stub.calls != 1 {
			t.Fatalf("status = %d, calls = %d", w.Code, stub.calls)
		}
	})

	t.Run("policy deny is 403", func(t *testing.T) {
		stub := &stubDecider{decision: sdk.Decision{Allowed: false}}
		w, _ := middlewareRequest(t, stub, "Bearer jwt")
		if w.Code != http.StatusForbidden || stub.calls != 1 {
			t.Fatalf("status = %d, calls = %d", w.Code, stub.calls)
		}
	})

	t.Run("decision error is 503, never allow", func(t *testing.T) {
		stub := &stubDecider{err: errors.New("auth-service down")}
		w, _ := middlewareRequest(t, stub, "Bearer jwt")
		if w.Code != http.StatusServiceUnavailable || stub.calls != 1 {
			t.Fatalf("status = %d, calls = %d", w.Code, stub.calls)
		}
	})
}

// TestRequireDelegatesTemplateAndAttrs 中间件只传模板与 token，身份由 Decider 决定并注入 context。
func TestRequireDelegatesTemplateAndAttrs(t *testing.T) {
	stub := &stubDecider{decision: sdk.Decision{Allowed: true, UserID: "u_from_token"}}
	w, stub := middlewareRequest(t, stub, "Bearer jwt")
	if w.Code != http.StatusNoContent || w.Body.String() != "u_from_token" {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if stub.input.Token != "jwt" || stub.input.Resource != "/api/v1/orders/:id" || stub.input.Action != "get" {
		t.Fatalf("input = %+v", stub.input)
	}
	if stub.input.Attrs["request.path"] != "/api/v1/orders/42" || stub.input.Attrs["env.remote_ip"] == "" {
		t.Fatalf("attrs = %+v", stub.input.Attrs)
	}
}

// TestPatternResource 从 ServeMux 注册模板派生资源模板，不从 URL 猜。
func TestPatternResource(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/orders/42", nil)
	req.Header.Set("Authorization", "Bearer jwt")
	req.Pattern = "GET /api/v1/orders/{id}"
	stub := &stubDecider{decision: sdk.Decision{Allowed: true}}
	handler := sdk.Require(stub, "get", nil, nil)(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d", w.Code)
	}
	if stub.input.Resource != "/api/v1/orders/:id" {
		t.Fatalf("resource = %q", stub.input.Resource)
	}
}

// TestAuthorizerImplementsDecider gRPC Authorizer 可直接作为中间件决策器。
func TestAuthorizerImplementsDecider(t *testing.T) {
	var decider sdk.Decider = sdk.NewAuthorizerFromClient(okAuthRPC{}, 0)
	d, err := decider.Decide(context.Background(), sdk.IntrospectInput{
		Token: "jwt", Resource: "/r", Action: "get",
	})
	if err != nil || !d.Allowed || d.UserID != "u1" {
		t.Fatalf("decision = %+v / %v", d, err)
	}
}

func TestRequireAcceptsDPoPAuthorizationSchemeAndRejectsMissingProof(t *testing.T) {
	rec := &stubDecider{decision: sdk.Decision{Allowed: true, UserID: "u_dpop", TenantID: "t1"}}
	h := sdk.Require(rec, "get", func(*http.Request) string { return "/api/v1/orders/:id" }, nil)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
	)

	// 1) Authorization: DPoP 缺少 DPoP 证明头 → 401，不调决策器。
	reqMissing := httptest.NewRequest(http.MethodGet, "https://orders.example.com/api/v1/orders/42", nil)
	reqMissing.Header.Set("Authorization", "DPoP dpop-access-token")
	wMissing := httptest.NewRecorder()
	h.ServeHTTP(wMissing, reqMissing)
	if wMissing.Code != http.StatusUnauthorized {
		t.Fatalf("DPoP scheme without proof status = %d, want 401", wMissing.Code)
	}
	if rec.calls != 0 {
		t.Fatal("decider must not run when DPoP proof header is missing")
	}

	// 2) Authorization: DPoP + DPoP 证明头 → 转发 token 与证明到决策器并放行。
	reqValid := httptest.NewRequest(http.MethodGet, "https://orders.example.com/api/v1/orders/42", nil)
	reqValid.Header.Set("Authorization", "DPoP dpop-access-token")
	reqValid.Header.Set("DPoP", "signed-dpop-proof")
	wValid := httptest.NewRecorder()
	h.ServeHTTP(wValid, reqValid)
	if wValid.Code != http.StatusOK {
		t.Fatalf("DPoP scheme with proof status = %d, want 200", wValid.Code)
	}
	if rec.input.Token != "dpop-access-token" || rec.input.DPoP != "signed-dpop-proof" || rec.input.DPoPMethod != http.MethodGet {
		t.Fatalf("forwarded input = %+v", rec.input)
	}
}

func TestGRPCAuthorizerDecideFailsClosedOnDPoP(t *testing.T) {
	authz := sdk.NewAuthorizerFromClient(okAuthRPC{}, 0)
	if _, err := authz.Decide(context.Background(), sdk.IntrospectInput{
		Token: "jwt", Resource: "/r", Action: "get", DPoP: "proof",
	}); err == nil {
		t.Fatal("gRPC Authorizer.Decide must fail closed when DPoP proof is present")
	}
}
