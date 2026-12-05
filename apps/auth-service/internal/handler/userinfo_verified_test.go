package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
)

type verifiedClients struct {
	*memClients
	user *domain.User
}

func (c *verifiedClients) Userinfo(_ context.Context, tenant, user string) (*domain.User, error) {
	u := *c.user
	u.ID, u.TenantID = user, tenant
	return &u, nil
}

func userinfoRouterWithUser(t *testing.T, user *domain.User) (*handler.OIDCRouter, *handler.Client, *oidc.KeyManager) {
	t.Helper()
	return newOIDCRouter(func(o *testsupport.OIDCRouterOptions) {
		cl := &handler.Client{
			RedirectURIs: []string{"https://app.example.com/cb"}, PostLogoutRedirectURIs: []string{"https://app.example.com/logout"},
			Status: "active", ClientType: "public", TokenEndpointAuthMethod: "none",
			GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid", "email", "phone"},
			ResourceAudiences: []string{oidc.UserinfoAudience},
			TenantID: "t_1", ClientID: "app1", RedirectURI: "https://app.example.com/cb", Name: "verified test",
		}
		o.Clients = &verifiedClients{
			memClients: &memClients{clients: map[string]*handler.Client{"t_1:app1": cl}},
			user:       user,
		}
	})
}

// TestUserinfoVerifiedClaims 守护 R-07：email/phone scope 必须带 verified 标志，
// 且取值来自 users.*_verified_at；未验证时明确为 false。
func TestUserinfoVerifiedClaims(t *testing.T) {
	verifiedAt := time.Now().Add(-time.Hour)
	for _, tc := range []struct {
		name string
		user *domain.User
		want bool
	}{
		{name: "verified", user: &domain.User{EmailVerifiedAt: &verifiedAt, PhoneVerifiedAt: &verifiedAt}, want: true},
		{name: "unverified", user: &domain.User{}, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := tc.user
			u.Status, u.Email, u.Phone, u.Username = "active", "alice@example.com", "13800000001", "alice"
			r, _, km := userinfoRouterWithUser(t, u)
			token, err := km.Sign(oidc.TokenClaims{
				TenantID: "t_1", Subject: "u1", ClientID: "app1",
				Audience: oidc.UserinfoAudience, Scope: "openid email phone",
			}, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/oauth2/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
			}
			var data map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
				t.Fatal(err)
			}
			if got, ok := data["email_verified"].(bool); !ok || got != tc.want {
				t.Fatalf("email_verified = %v, want %v (body %s)", data["email_verified"], tc.want, w.Body.String())
			}
			if got, ok := data["phone_number_verified"].(bool); !ok || got != tc.want {
				t.Fatalf("phone_number_verified = %v, want %v", data["phone_number_verified"], tc.want)
			}
		})
	}
}
