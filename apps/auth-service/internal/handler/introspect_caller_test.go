package handler_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	authpb "github.com/iam-platform/iam/packages/go/proto"
)

type allowIntrospector struct{}

func (allowIntrospector) Authorize(_ context.Context, _ *authpb.AuthorizeRequest) (*authpb.AuthorizeResponse, error) {
	return &authpb.AuthorizeResponse{Allowed: true, UserId: "u1", TenantId: "t1"}, nil
}

func (allowIntrospector) AuthorizeClaims(_ context.Context, _ *authpb.AuthorizeRequest, _ oidc.TokenClaims) (*authpb.AuthorizeResponse, error) {
	return &authpb.AuthorizeResponse{Allowed: true, UserId: "u1", TenantId: "t1"}, nil
}

func newCallerIntrospectRouter(t *testing.T, secretHash string) *handler.OIDCRouter {
	t.Helper()
	gin.SetMode(gin.TestMode)
	client := &oidc.Client{
		TenantID: "t1", ClientID: "resource-server", Name: "resource server",
		ClientType: "confidential", TokenEndpointAuthMethod: "client_secret_basic",
		Status: "active", SecretHash: secretHash,
		GrantTypes: []string{"client_credentials"}, Scopes: []string{"introspect"},
		ResourceAudiences: []string{"/api/v1/orders/:id"},
	}
	clients := &memClients{clients: map[string]*handler.Client{"t1:resource-server": client}}
	return testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Clients: clients, Issuer: "iss", Introspector: allowIntrospector{},
		IntrospectAuth: handler.NewClientIntrospectAuthenticator(clients),
	})
}

func callerIntrospectReq(t *testing.T, r *handler.OIDCRouter, body, basicUser, basicSecret string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/oauth2/authorize-check", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	if basicUser != "" {
		req.SetBasicAuth(basicUser, basicSecret)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// TestIntrospectRequiresResourceServerCredentials 守护 R-13：无凭证/错误凭证 401，
// 正确凭证才能拿到决策结果；已认证调用方只能查询注册范围内的 resource。
func TestIntrospectRequiresResourceServerCredentials(t *testing.T) {
	hash, err := passwordhash.Default().Hash("s3cret")
	if err != nil {
		t.Fatal(err)
	}
	r := newCallerIntrospectRouter(t, hash)
	body := `{"tenant_id":"t1","token":"jwt","resource":"/api/v1/orders/:id","action":"get"}`

	for _, tc := range []struct {
		name, user, secret, requestBody string
		want                            int
	}{
		{name: "no credentials", requestBody: body, want: http.StatusUnauthorized},
		{name: "wrong secret", user: "resource-server", secret: "wrong", requestBody: body, want: http.StatusUnauthorized},
		{name: "public client cannot call", user: "unknown", secret: "s3cret", requestBody: body, want: http.StatusUnauthorized},
		{name: "valid credentials", user: "resource-server", secret: "s3cret", requestBody: body, want: http.StatusOK},
		{
			name: "resource outside caller scope", user: "resource-server", secret: "s3cret", want: http.StatusForbidden,
			requestBody: `{"tenant_id":"t1","token":"jwt","resource":"/api/v1/admin/:id","action":"get"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := callerIntrospectReq(t, r, tc.requestBody, tc.user, tc.secret)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d, body = %s", w.Code, tc.want, w.Body.String())
			}
		})
	}
}
