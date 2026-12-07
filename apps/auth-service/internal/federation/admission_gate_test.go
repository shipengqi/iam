package federation

import (
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"

	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// newGatedService 构造带可控准入的联邦服务，并返回状态存储以便断言「state 是否被消费」。
func newGatedService(t *testing.T, cfg domain.TenantConfig, providers map[string]*domain.IdentityProvider) (*Service, *tenantadmission.StubAdmission, *MemoryStateStore) {
	t.Helper()
	samlProvider, err := NewSAMLProvider(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "cn-north-1", 1))
	issuer, err := sessionissue.New(adm, sso.NewMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	states := NewMemoryStateStore()
	svc := NewService(
		&fakeProviderStore{providers: providers}, states,
		&fakeResolver{user: &domain.User{ID: "u_test", Status: "active", CredentialVersion: 1}},
		issuer, "http://localhost:18080", samlProvider, completiontest.ForUser(&domain.User{ID: "u_test", Status: "active", CredentialVersion: 1}, adm),
	)
	return svc, adm, states
}

// TestFederationCallbackAdmissionDeniedBeforeStateTake 守护顺序：
// 准入必须在消费 state 之前完成，否则跨区/不可用租户会白烧一次性 state。
func TestFederationCallbackAdmissionDeniedBeforeStateTake(t *testing.T) {
	svc, adm, states := newGatedService(t, domain.DefaultTenantConfig(), map[string]*domain.IdentityProvider{
		"ldap": {Key: "ldap", Type: "ldap", Name: "Corp LDAP", Config: `{}`, Status: "active"},
	})
	ctx := context.Background()
	if err := states.Save(ctx, "t_test", "state-1", StateData{ProviderKey: "ldap", ReturnURL: "/dashboard"}, time.Minute); err != nil {
		t.Fatal(err)
	}

	denial := response.NewAPIError(response.CodeForbidden, "tenant region mismatch", nil)
	adm.SetErr(denial)

	_, _, _, err := svc.Callback(ctx, "t_test", "ldap", "state-1", httptest.NewRequest("GET", "/callback?state=state-1", nil), false)
	if !errors.Is(err, denial) && err.Error() != denial.Error() {
		t.Fatalf("expected admission denial to surface unchanged, got %v", err)
	}
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeForbidden {
		t.Fatalf("denial must stay a typed 403, got %v", err)
	}
	if _, takeErr := states.Take(ctx, "t_test", "state-1"); takeErr != nil {
		t.Fatalf("state must NOT be consumed when admission is denied: %v", takeErr)
	}
}

// TestFederationBeginAdmissionDeniedBeforeProviderLookup 守护联邦链路起点：
// Begin 必须在读取 IdP 配置和生成 state 之前完成准入，跨区租户拿不到跳转 URL。
func TestFederationBeginAdmissionDeniedBeforeProviderLookup(t *testing.T) {
	svc, adm, _ := newGatedService(t, domain.DefaultTenantConfig(), map[string]*domain.IdentityProvider{
		"ldap": {Key: "ldap", Type: "ldap", Name: "Corp LDAP", Config: `{}`, Status: "active"},
	})
	denial := response.NewAPIError(response.CodeForbidden, "tenant region mismatch", nil)
	adm.SetErr(denial)

	_, err := svc.Begin(context.Background(), "t_test", "ldap", "/dashboard")
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeForbidden {
		t.Fatalf("Begin must surface admission denial unchanged as 403, got %v", err)
	}
	if adm.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", adm.CallCount())
	}
}

// TestFederationPasswordLoginDeniedWhenSSODisabled 守护：关闭 SSO 的租户
// 在触碰 IdP 适配器之前就被拒绝（LDAP 适配器在这里根本不可用，仍应 403 而非别的码）。
func TestFederationPasswordLoginDeniedWhenSSODisabled(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.SSOEnabled = false
	svc, _, _ := newGatedService(t, cfg, map[string]*domain.IdentityProvider{
		"ldap": {Key: "ldap", Type: "ldap", Name: "Corp LDAP", Config: `{}`, Status: "active"},
	})

	_, _, err := svc.PasswordLogin(context.Background(), "t_test", "ldap", httptest.NewRequest("POST", "/ldap/login", nil), false)
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeForbidden {
		t.Fatalf("SSO disabled must be a typed 403, got %v", err)
	}
}

// TestFederationIssuedCookieCarriesAdmittedTTL 守护：Cookie 属性与 TTL 来自已准入策略，
// 而不是默认值（这里把租户 TTL 改成 600 秒，Cookie 必须跟着变）。
func TestFederationIssuedCookieCarriesAdmittedTTL(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.SSOSessionTTL = 600
	svc, _, states := newGatedService(t, cfg, map[string]*domain.IdentityProvider{
		"ldap": {Key: "ldap", Type: "ldap", Name: "Corp LDAP", Config: `{"ldap":{"server":"127.0.0.1","base_dn":"dc=example"}}`, Status: "active"},
	})
	_ = states

	ctx := context.Background()
	ticket, err := svc.sessionIss.Admit(ctx, "t_test")
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	issued, err := svc.sessionIss.Issue(ctx, ticket, authn.NewContext("t_test", "u_test", 1, time.Now().UTC(), authn.MethodFederated), true)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	cookie := issued.Cookie()
	if cookie.MaxAge != 600 || cookie.Name != sessionissue.CookieName || !cookie.HttpOnly || !cookie.Secure {
		t.Fatalf("cookie attributes = %+v", cookie)
	}
	if !issued.Session.ExpiresAt.After(issued.Session.CreatedAt) {
		t.Fatalf("unexpected session window: %+v", issued.Session)
	}
}
