package oidc_test

import (
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
)

// TestClientEligibilityDecide 是唯一谓词的一张表：五个调用面过去各自检查一个
// 不一致的子集，这里把「已登记 / active / 目标租户匹配 / 能力标志」全部列在同一张表里。
func TestClientEligibilityDecide(t *testing.T) {
	active := func() *oidc.Client {
		return &oidc.Client{
			TenantID: "t_1", ClientID: "app1", Status: oidc.ClientStatusActive,
			BackChannelLogoutURI: "https://app.example.com/backchannel",
		}
	}

	cases := []struct {
		name string
		in   oidc.ClientEligibility
		want oidc.ClientEligibilityReason
	}{
		{
			name: "nil client is not registered",
			in:   oidc.ClientEligibility{Client: nil, TargetTenant: "t_1"},
			want: oidc.ClientNotRegistered,
		},
		{
			name: "lookup error is not registered",
			in:   oidc.ClientEligibility{Client: active(), LookupErr: errors.New("store down"), TargetTenant: "t_1"},
			want: oidc.ClientNotRegistered,
		},
		{
			name: "disabled client is inactive",
			in: oidc.ClientEligibility{
				Client:       func() *oidc.Client { c := active(); c.Status = "disabled"; return c }(),
				TargetTenant: "t_1",
			},
			want: oidc.ClientInactive,
		},
		{
			name: "wrong target tenant",
			in:   oidc.ClientEligibility{Client: active(), TargetTenant: "t_2"},
			want: oidc.ClientWrongTenant,
		},
		{
			name: "missing back-channel logout URI",
			in: oidc.ClientEligibility{
				Client:       func() *oidc.Client { c := active(); c.BackChannelLogoutURI = ""; return c }(),
				TargetTenant: "t_1", NeedLogoutURI: true,
			},
			want: oidc.ClientMissingLogoutURI,
		},
		{
			name: "session required but no sid",
			in: oidc.ClientEligibility{
				Client: func() *oidc.Client {
					c := active()
					c.BackChannelLogoutSessionRequired = true
					return c
				}(),
				TargetTenant: "t_1", NeedLogoutURI: true, NeedSessionID: true, SessionID: "",
			},
			want: oidc.ClientSessionRequired,
		},
		{
			name: "eligible with all capabilities",
			in: oidc.ClientEligibility{
				Client: func() *oidc.Client {
					c := active()
					c.BackChannelLogoutSessionRequired = true
					return c
				}(),
				TargetTenant: "t_1", NeedLogoutURI: true, NeedSessionID: true, SessionID: "sid-1",
			},
			want: oidc.ClientEligible,
		},
		{
			name: "no target tenant context skips tenant comparison",
			in:   oidc.ClientEligibility{Client: active()},
			want: oidc.ClientEligible,
		},
		{
			name: "capability not requested ignores missing URI",
			in: oidc.ClientEligibility{
				Client:       func() *oidc.Client { c := active(); c.BackChannelLogoutURI = ""; return c }(),
				TargetTenant: "t_1",
			},
			want: oidc.ClientEligible,
		},
		{
			name: "session not required ignores missing sid",
			in: oidc.ClientEligibility{
				Client: active(), TargetTenant: "t_1", NeedLogoutURI: true, NeedSessionID: true,
			},
			want: oidc.ClientEligible,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.in.Decide(); got != tc.want {
				t.Fatalf("Decide() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestClientEligibilityPreservesOAuthErrors 守护调用面对 reason 的映射：
// 已登记/active 判定被收进深模块后，Check 与 Authenticate 的既有错误码/状态码逐字不变。
func TestClientEligibilityPreservesOAuthErrors(t *testing.T) {
	nilClient := (*oidc.Client)(nil)
	disabled := &oidc.Client{Status: "disabled", TenantID: "t_1", ClientID: "app1"}

	assertUnauthorizedClient := func(t *testing.T, err error) {
		t.Helper()
		var oauth *oidc.OAuthError
		if !errors.As(err, &oauth) || oauth.Code != "unauthorized_client" || oauth.Status != 400 {
			t.Fatalf("Check error = %+v, want unauthorized_client/400", err)
		}
	}
	assertInvalidClient := func(t *testing.T, err error) {
		t.Helper()
		var oauth *oidc.OAuthError
		if !errors.As(err, &oauth) || oauth.Code != "invalid_client" || oauth.Status != 401 {
			t.Fatalf("Authenticate error = %+v, want invalid_client/401", err)
		}
	}

	for _, c := range []*oidc.Client{nilClient, disabled} {
		assertUnauthorizedClient(t, c.Check("authorization_code", "openid", oidc.UserinfoAudience))
		assertInvalidClient(t, c.Authenticate("none", ""))
	}
}
