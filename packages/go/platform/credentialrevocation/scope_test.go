package credentialrevocation

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

var errTestCritical = errors.New("critical step failed")

// C3/N16：撤销范围只能由显式 Target 决定，UserID 仅用于归属与权限判断。
func TestExplicitRevocationTargets(t *testing.T) {
	cases := []struct {
		name  string
		scope Scope
		want  []string
	}{
		{
			name: "account bumps generation and marks user",
			scope: Scope{TenantID: "t1", UserID: "u1", Target: TargetAccount,
				SessionID: "s1", JTI: "j1", FamilyID: "f1", Reason: ReasonLogout},
			want: []string{StepBumpCredentialVersion, StepRevokeUser, StepDeleteSessions,
				StepRevokeSession, StepRevokeFamily, StepRevokeJTI},
		},
		{
			name: "session cannot escalate to user with subject present",
			scope: Scope{TenantID: "t1", UserID: "u1", SessionID: "s1",
				Target: TargetSession, JTI: "j1", Reason: ReasonLogout},
			want: []string{StepRevokeSession, StepDeleteSession, StepRevokeJTI},
		},
		{
			name:  "family is isolated from user and other families",
			scope: Scope{TenantID: "t1", UserID: "u1", FamilyID: "f1", JTI: "j1", Target: TargetFamily, Reason: ReasonRefreshReplay},
			want:  []string{StepRevokeFamily, StepRevokeJTI},
		},
		{
			name:  "single token ignores subject",
			scope: Scope{TenantID: "t1", UserID: "u1", JTI: "j1", Target: TargetToken, Reason: ReasonLogout},
			want:  []string{StepRevokeJTI},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := NewMemorySink()
			svc := New(sink, NewMemoryReporter(), time.Hour)
			if err := svc.Revoke(context.Background(), tc.scope); err != nil {
				t.Fatalf("Revoke: %v", err)
			}
			if got := sink.Steps(); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("steps = %v, want %v", got, tc.want)
			}
			for _, forbidden := range []string{StepBumpCredentialVersion, StepRevokeUser} {
				if tc.scope.Target != TargetAccount && containsStep(sink.Steps(), forbidden) {
					t.Fatalf("target %s must never run %s", tc.scope.Target, forbidden)
				}
			}
		})
	}
}

func TestInvalidScopeFailsClosedWithoutWrites(t *testing.T) {
	for _, scope := range []Scope{
		{TenantID: "t1", UserID: "u1", Reason: ReasonLogout},                    // missing target
		{TenantID: "t1", UserID: "u1", Target: TargetAccount, Reason: ReasonLogout}, // account requires user (has user) -> valid, skip
		{TenantID: "t1", Target: TargetSession, Reason: ReasonLogout},            // session without id
		{TenantID: "t1", UserID: "u1", Target: TargetFamily, Reason: ReasonRefreshReplay},
		{TenantID: "t1", UserID: "u1", Target: TargetToken, Reason: ReasonLogout},
	} {
		if scope.Target == TargetAccount {
			continue
		}
		sink := NewMemorySink()
		err := New(sink, NewMemoryReporter(), time.Hour).Revoke(context.Background(), scope)
		api, ok := err.(*response.APIError)
		if !ok || api.HTTPStatus != 503 || api.Code != response.CodeStateUnavailable {
			t.Fatalf("scope %+v: want 503 STATE_UNAVAILABLE, got %v", scope, err)
		}
		if got := sink.Steps(); len(got) != 0 {
			t.Fatalf("invalid scope wrote steps %v", got)
		}
	}
}

func TestCriticalStepFailureStopsBeforeWeakerSteps(t *testing.T) {
	sink := NewMemorySink()
	sink.SetFail(StepRevokeSession, errTestCritical)
	err := New(sink, NewMemoryReporter(), time.Hour).Revoke(context.Background(),
		Scope{TenantID: "t1", UserID: "u1", SessionID: "s1", Target: TargetSession, Reason: ReasonLogout})
	if err == nil {
		t.Fatal("critical failure must not be swallowed")
	}
	if got := sink.Steps(); !reflect.DeepEqual(got, []string{StepRevokeSession}) {
		t.Fatalf("steps after critical failure = %v", got)
	}
}

func containsStep(steps []string, want string) bool {
	for _, s := range steps {
		if s == want {
			return true
		}
	}
	return false
}
