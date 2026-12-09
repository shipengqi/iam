package handler_test

import (
	"github.com/iam-platform/iam/packages/go/domain"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
)

type fixedPermissions struct{ codes []string }

func (f fixedPermissions) PermissionsFor(context.Context, string, string) ([]string, error) {
	return append([]string(nil), f.codes...), nil
}

// scopeFixture 装配一条带可控权限集合的授权码链路。
func scopeFixture(t *testing.T, granted []string) map[string]any {
	t.Helper()
	sessions := sso.NewMemoryStore()
	r, client, _ := newOIDCRouter(func(o *testsupport.OIDCRouterOptions) {
		o.Sessions = sessions
		o.SessionIss = sessionissue.NewStub(sessions)
		o.Permissions = fixedPermissions{codes: granted}
	})
	// 目录里声明了两个业务权限点；用户实际拥有多少个由 PermissionsFor 决定。
	client.PermissionPoints = []string{"orders:read", "orders:write"}

	sess, err := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		// 多要了一个用户没有的权限点：应降级签发交集，而不是整体拒绝。
		"scope": {"openid profile orders:read orders:write"},
		"state": {"xyz"}, "code_challenge": {oidc.CodeChallenge(verifier)},
		"code_challenge_method": {"S256"},
	}
	query := pushAuthorize(t, r, "", q, "")
	authReq := httptest.NewRequest("GET", "/oauth2/authorize?"+query.Encode(), nil)
	authReq.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, authReq)
	if w.Code != http.StatusFound {
		t.Fatalf("authorize status = %d, body = %s", w.Code, w.Body.String())
	}
	location := w.Header().Get("Location")
	if !strings.Contains(location, "code=") {
		t.Fatalf("no authorization code: %q", location)
	}
	code := strings.Split(strings.Split(location, "code=")[1], "&")[0]

	exchange := func(verifier string) map[string]any {
		form := url.Values{
			"grant_type": {"authorization_code"}, "code": {code},
			"code_verifier": {verifier}, "client_id": {"app1"},
			"redirect_uri": {"https://app.example.com/cb"},
		}
		req := httptest.NewRequest("POST", "/oauth2/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tw := httptest.NewRecorder()
		r.ServeHTTP(tw, req)
		if tw.Code != http.StatusOK {
			t.Fatalf("token status = %d, body = %s", tw.Code, tw.Body.String())
		}
		var tokens map[string]any
		if err := json.Unmarshal(tw.Body.Bytes(), &tokens); err != nil {
			t.Fatal(err)
		}
		return tokens
	}
	return exchange(verifier)
}

func TestScopeIsIntersectedWithGrantedPermissions(t *testing.T) {
	tokens := scopeFixture(t, []string{"orders:read"})
	if got := tokens["scope"]; got != "openid profile orders:read" {
		t.Fatalf("signed scope = %v, want intersection", got)
	}
}

func TestScopeIntersectionKeepsBuiltinsWhenUserHasNoBusinessPermission(t *testing.T) {
	tokens := scopeFixture(t, nil)
	if got := tokens["scope"]; got != "openid profile" {
		t.Fatalf("signed scope = %v, want builtins only (degrade, not reject)", got)
	}
}
