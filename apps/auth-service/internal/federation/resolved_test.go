package federation

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
)

// recordingAdapter 是可注入的协议适配器；stateful 模拟 CAS 的 ?state= 约定。
type recordingAdapter struct {
	stateful         bool
	beginURL         string
	authURL          string
	beginCalls       int
	authCalls        int
	beginState       StateData
	beginStateString string
}

func (a *recordingAdapter) Type() string { return "fake" }

func (a *recordingAdapter) CallbackURL(base, state string) string {
	if a.stateful {
		return base + "?state=" + url.QueryEscape(state)
	}
	return base
}

func (a *recordingAdapter) Begin(_ context.Context, _ *domain.IdentityProvider, _ domain.IdPConfig,
	callbackURL, state string, stateData *StateData) (BeginResult, error) {
	a.beginCalls++
	a.beginURL = callbackURL
	a.beginStateString = state
	a.beginState = *stateData
	return BeginResult{RedirectURL: "https://idp.example/start"}, nil
}

func (a *recordingAdapter) Authenticate(_ context.Context, _ *domain.IdentityProvider, _ domain.IdPConfig,
	callbackURL string, _ *http.Request, _ StateData) (*domain.FederatedIdentity, error) {
	a.authCalls++
	a.authURL = callbackURL
	return &domain.FederatedIdentity{Subject: "external-1"}, nil
}

// callbackPath 是每个 purpose 对应的权威回调路径，测试与实现共用同一张表，
// 避免断言里再写一遍「登录和绑定用同一个 /callback」的旧假设。
func callbackPath(purpose Purpose) string {
	if purpose == PurposeLink {
		return "/link/callback"
	}
	return "/callback"
}

// TestResolvedProviderPurposeStateMachine 是 provider × purpose 的状态机表测试：
// 每个适配器策略都只在一个地方声明回调 URL，每个 purpose 只能消费自己的 state。
func TestResolvedProviderPurposeStateMachine(t *testing.T) {
	principal := LinkPrincipal{UserID: "u_local", CredentialVersion: 3, AuthTime: time.Now().UTC(), Methods: []string{"pwd"}}
	for _, tc := range []struct {
		name     string
		stateful bool
	}{
		{name: "plain-provider", stateful: false},
		{name: "cas-like-provider", stateful: true},
	} {
		for _, purpose := range []Purpose{PurposeLogin, PurposeLink} {
			t.Run(tc.name+"/"+string(purpose), func(t *testing.T) {
				adapter := &recordingAdapter{stateful: tc.stateful}
				svc := newTestService(t, map[string]*domain.IdentityProvider{
					"idp": {Key: "idp", Type: "fake", Name: "Fake", Config: `{}`, Status: "active"},
				})
				svc.adapters["fake"] = adapter
				ctx := context.Background()
				_, resolved, err := svc.resolve(ctx, "t_test", "idp")
				if err != nil {
					t.Fatal(err)
				}

				begin, err := resolved.Begin(ctx, "t_test", purpose, "/dashboard", principal)
				if err != nil {
					t.Fatalf("Begin: %v", err)
				}
				if begin.FormFields["state"] == "" || adapter.beginCalls != 1 {
					t.Fatalf("begin result = %+v, calls = %d", begin, adapter.beginCalls)
				}
				wantURL := "http://localhost:18080/api/v1/federation/idp" + callbackPath(purpose)
				if tc.stateful {
					wantURL += "?state=" + url.QueryEscape(adapter.beginStateString)
				}
				if adapter.beginURL != wantURL || resolved.CallbackURL(purpose, adapter.beginStateString) != wantURL {
					t.Fatalf("callback URL = %q, want %q", adapter.beginURL, wantURL)
				}
				if adapter.beginState.Purpose != string(purpose) || adapter.beginState.ProviderKey != "idp" ||
					adapter.beginState.ReturnURL != "/dashboard" {
					t.Fatalf("state envelope = %+v", adapter.beginState)
				}
				if purpose == PurposeLink {
					if adapter.beginState.LinkPrincipal.UserID != principal.UserID {
						t.Fatalf("link principal missing from link envelope: %+v", adapter.beginState)
					}
				} else if adapter.beginState.LinkPrincipal.UserID != "" {
					t.Fatalf("login envelope must not carry a link principal: %+v", adapter.beginState)
				}

				req := httptest.NewRequest(http.MethodGet, "/callback?state="+adapter.beginStateString, nil)
				stateData, identity, err := resolved.Authenticate(ctx, "t_test", adapter.beginStateString, req, purpose)
				if err != nil || identity == nil || identity.Subject != "external-1" {
					t.Fatalf("Authenticate: %+v %v", identity, err)
				}
				if stateData.Purpose != string(purpose) || adapter.authCalls != 1 {
					t.Fatalf("wrong state consumed: %+v, calls = %d", stateData, adapter.authCalls)
				}
				wantAuthURL := "http://localhost:18080/api/v1/federation/idp" + callbackPath(purpose)
				if tc.stateful {
					wantAuthURL += "?state=" + url.QueryEscape(adapter.beginStateString)
				}
				if adapter.authURL != wantAuthURL {
					t.Fatalf("auth callback URL = %q, want %q", adapter.authURL, wantAuthURL)
				}
			})
		}
	}
}

// TestAUTH08LinkPurposeUsesLinkCallbackPath 是 AUTH-08 的回归测试：
// 自助绑定必须以 /link/callback 作为外部回跳地址，登录仍是 /callback。
// 两者共用 /callback 时，IdP 会把绑定回调打到登录路由，Authenticate 因
// purpose 不匹配返回 ErrStateInvalid，绑定永远无法完成。
func TestAUTH08LinkPurposeUsesLinkCallbackPath(t *testing.T) {
	ctx := context.Background()
	principal := LinkPrincipal{UserID: "u_local", CredentialVersion: 3, AuthTime: time.Now().UTC(), Methods: []string{"pwd"}}
	for _, stateful := range []bool{false, true} {
		adapter := &recordingAdapter{stateful: stateful}
		svc := newTestService(t, map[string]*domain.IdentityProvider{
			"idp": {Key: "idp", Type: "fake", Config: `{}`, Status: "active"},
		})
		svc.adapters["fake"] = adapter

		// 登录入口保持 /callback，不能被绑定的修复带偏。
		if _, err := svc.Begin(ctx, "t_test", "idp", "/"); err != nil {
			t.Fatalf("Begin: %v", err)
		}
		loginBase := "http://localhost:18080/api/v1/federation/idp/callback"
		if !strings.HasPrefix(adapter.beginURL, loginBase) {
			t.Fatalf("login callback URL = %q, want prefix %q", adapter.beginURL, loginBase)
		}

		begin, err := svc.BeginLink(ctx, "t_test", "idp", "/settings", principal)
		if err != nil {
			t.Fatalf("BeginLink: %v", err)
		}
		linkBase := "http://localhost:18080/api/v1/federation/idp/link/callback"
		if !strings.HasPrefix(adapter.beginURL, linkBase) {
			t.Fatalf("link callback URL = %q, want prefix %q", adapter.beginURL, linkBase)
		}

		// 回调侧传给适配器的 redirect_uri 必须与发起侧一致，否则 OIDC 换 token 失败。
		state := begin.FormFields["state"]
		req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/idp/link/callback?state="+state, nil)
		if _, _, err := svc.LinkCallback(ctx, "t_test", "idp", state, req); err == nil {
			t.Fatal("LinkCallback without a binding store must fail")
		}
		if !strings.HasPrefix(adapter.authURL, linkBase) {
			t.Fatalf("auth callback URL = %q, want prefix %q", adapter.authURL, linkBase)
		}
	}
}

// TestResolvedProviderRejectsCrossPurposeAndCrossProvider 守护 login/link 分离：
// 适配器不允许被调用，state 一次性语义由 Take 保证。
func TestResolvedProviderRejectsCrossPurposeAndCrossProvider(t *testing.T) {
	ctx := context.Background()
	adapter := &recordingAdapter{}
	svc := newTestService(t, map[string]*domain.IdentityProvider{
		"a": {Key: "a", Type: "fake", Config: `{}`, Status: "active"},
		"b": {Key: "b", Type: "fake", Config: `{}`, Status: "active"},
	})
	svc.adapters["fake"] = adapter
	_, a, err := svc.resolve(ctx, "t_test", "a")
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := svc.resolve(ctx, "t_test", "b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Begin(ctx, "t_test", PurposeLogin, "/", LinkPrincipal{}); err != nil {
		t.Fatal(err)
	}
	state := adapter.beginStateString
	req := httptest.NewRequest(http.MethodGet, "/callback?state="+state, nil)
	if _, _, err := a.Authenticate(ctx, "t_test", state, req, PurposeLink); !errors.Is(err, ErrStateInvalid) {
		t.Fatalf("cross-purpose state accepted: %v", err)
	}
	// login state 已被上一步拒绝时没有消费，仍可被另一个 provider 误用；换 key 必须失败。
	if _, _, err := b.Authenticate(ctx, "t_test", state, req, PurposeLogin); !errors.Is(err, ErrStateInvalid) {
		t.Fatalf("cross-provider state accepted: %v", err)
	}
	if adapter.authCalls != 0 {
		t.Fatalf("adapter must not authenticate on invalid state, calls = %d", adapter.authCalls)
	}
	// Take 是原子的：即使用途不匹配，state 也已作废，不能留作后续重放。
	if _, _, err := a.Authenticate(ctx, "t_test", state, req, PurposeLogin); !errors.Is(err, ErrStateInvalid) {
		t.Fatal("consumed state must not be reusable")
	}
	if _, err := a.Begin(ctx, "t_test", PurposeLogin, "/", LinkPrincipal{}); err != nil {
		t.Fatal(err)
	}
	fresh := adapter.beginStateString
	if _, _, err := a.Authenticate(ctx, "t_test", fresh, req, PurposeLogin); err != nil {
		t.Fatalf("fresh login state must work: %v", err)
	}
	if _, _, err := a.Authenticate(ctx, "t_test", fresh, req, PurposeLogin); !errors.Is(err, ErrStateInvalid) {
		t.Fatal("state must be single-use")
	}
}

// TestCASCallbackQuirkLivesInAdapter 断言 CAS quirk 只有一个实现点。
func TestCASCallbackQuirkLivesInAdapter(t *testing.T) {
	cas := CASProvider{}
	got := cas.CallbackURL("http://issuer/cb", "a b&c")
	if !strings.HasSuffix(got, "?state=a+b%26c") {
		t.Fatalf("CAS callback URL = %q", got)
	}
	plain := OIDCProvider{}
	if got := plain.CallbackURL("http://issuer/cb", "a b&c"); got != "http://issuer/cb" {
		t.Fatalf("plain callback URL mutated: %q", got)
	}
}
