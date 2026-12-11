package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type recordingRevocation struct {
	steps []string
	err   error
}

func (s *recordingRevocation) Revoke(context.Context, platformcred.Scope) error {
	s.steps = append(s.steps, "revoke")
	return s.err
}

// TestLogoutResolveScope 是证据 → 范围的映射表：JTI 永远不扩大为账号级。
func TestLogoutResolveScope(t *testing.T) {
	for _, tc := range []struct {
		name       string
		evidence   logoutEvidence
		wantTarget platformcred.Target
		wantSID    string
		wantErr    bool
	}{
		{
			name: "session evidence", evidence: logoutEvidence{TenantID: "t1", UserID: "u1", SessionID: "s1", Trust: TrustSession},
			wantTarget: platformcred.TargetSession, wantSID: "s1",
		},
		{
			name: "bearer token evidence", evidence: logoutEvidence{TenantID: "t1", UserID: "u1", JTI: "j1", Trust: TrustBearer},
			wantTarget: platformcred.TargetToken,
		},
		{
			name: "bearer with session claim never widens", evidence: logoutEvidence{TenantID: "t1", UserID: "u1", SessionID: "s1", JTI: "j1", Trust: TrustBearer},
			wantTarget: platformcred.TargetToken,
		},
		{
			name: "missing target", evidence: logoutEvidence{TenantID: "t1", UserID: "u1", Trust: TrustBearer},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flow := newLogout(nil, nil, nil)
			scope, err := flow.Resolve(tc.evidence)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Resolve error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if scope.Target != tc.wantTarget || scope.SessionID != tc.wantSID {
				t.Fatalf("scope = %+v, want target %s session %q", scope, tc.wantTarget, tc.wantSID)
			}
			if scope.Target == platformcred.TargetAccount {
				t.Fatal("Resolve must never infer account-wide revocation")
			}
		})
	}
}

// TestLogoutExecuteOrderingAndCookiePolicy 守护 Revoke → 条件 Notify → 条件 Clear
// 的固定顺序；本地撤销失败时后面的副作用一步都不发生。
// cookieHandle 是请求 Cookie 指向的会话句柄：只有它与被撤销会话相同才清 Cookie。
func TestLogoutExecuteOrderingAndCookiePolicy(t *testing.T) {
	for _, tc := range []struct {
		name         string
		target       platformcred.Target
		policy       cookiePolicy
		cookieHandle string
		revErr       error
		wantSteps    []string
		wantStatus   int
	}{
		{
			name: "session always clears", target: platformcred.TargetSession, policy: clearCookieAlways,
			cookieHandle: "other", wantSteps: []string{"revoke", "notify", "clear"}, wantStatus: http.StatusOK,
		},
		{
			name: "session matching cookie", target: platformcred.TargetSession, policy: clearCookieOnlyIfMatches,
			cookieHandle: "s1", wantSteps: []string{"revoke", "notify", "clear"}, wantStatus: http.StatusOK,
		},
		{
			name: "session other cookie stays", target: platformcred.TargetSession, policy: clearCookieOnlyIfMatches,
			cookieHandle: "s2", wantSteps: []string{"revoke", "notify"}, wantStatus: http.StatusOK,
		},
		{
			name: "missing cookie stays", target: platformcred.TargetSession, policy: clearCookieOnlyIfMatches,
			cookieHandle: "", wantSteps: []string{"revoke", "notify"}, wantStatus: http.StatusOK,
		},
		{
			name: "token never notifies", target: platformcred.TargetToken, policy: clearCookieAlways,
			cookieHandle: "s1", wantSteps: []string{"revoke", "clear"}, wantStatus: http.StatusOK,
		},
		{
			name: "revocation failure stops everything", target: platformcred.TargetSession, policy: clearCookieAlways,
			revErr:    response.NewAPIError(response.CodeStateUnavailable, "store down", nil),
			wantSteps: []string{"revoke"}, wantStatus: http.StatusServiceUnavailable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rev := &recordingRevocation{err: tc.revErr}
			steps := &rev.steps
			flow := newLogout(rev,
				func(context.Context, platformcred.Scope, *oidc.Client) { *steps = append(*steps, "notify") },
				func(http.ResponseWriter, *http.Request) { *steps = append(*steps, "clear") },
			)
			scope := platformcred.Scope{TenantID: "t1", UserID: "u1", SessionID: "s1", Target: tc.target}
			if tc.target == platformcred.TargetToken {
				scope.SessionID, scope.JTI = "", "j1"
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/sso/logout", nil)
			w := httptest.NewRecorder()
			err := flow.Execute(context.Background(), w, req, scope, nil, tc.policy, tc.cookieHandle)
			if err != nil {
				response.Fail(w, err)
			}
			if w.Code != tc.wantStatus {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			if !reflect.DeepEqual(*steps, tc.wantSteps) {
				t.Fatalf("steps=%v, want %v", *steps, tc.wantSteps)
			}
			if tc.revErr != nil && !errors.Is(err, tc.revErr) {
				t.Fatalf("revocation error not surfaced: %v", err)
			}
		})
	}
}

func TestLogoutRevokeAllIsExplicit(t *testing.T) {
	var got platformcred.Scope
	steps := []string{}
	rev := revokeFunc(func(_ context.Context, scope platformcred.Scope) error {
		got = scope
		steps = append(steps, "revoke")
		return nil
	})
	flow := newLogout(rev,
		func(context.Context, platformcred.Scope, *oidc.Client) { steps = append(steps, "notify") },
		func(http.ResponseWriter, *http.Request) { steps = append(steps, "clear") },
	)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sso/logout-all", nil)
	if err := flow.RevokeAll(context.Background(), httptest.NewRecorder(), req, "t1", "u1"); err != nil {
		t.Fatal(err)
	}
	if got.Target != platformcred.TargetAccount || got.Reason != platformcred.ReasonLogoutAll ||
		got.SessionID != "" || got.JTI != "" {
		t.Fatalf("account-wide scope = %+v", got)
	}
	if !reflect.DeepEqual(steps, []string{"revoke", "clear"}) {
		t.Fatalf("steps=%v", steps)
	}
}

type revokeFunc func(context.Context, platformcred.Scope) error

func (f revokeFunc) Revoke(ctx context.Context, scope platformcred.Scope) error { return f(ctx, scope) }
