package credentialrevocation

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

func fullScope() Scope {
	return Scope{
		TenantID: "t1", UserID: "u1", SessionID: "s1", JTI: "j1", FamilyID: "f1",
		Target: TargetAccount, Reason: ReasonPasswordChanged,
	}
}

func accountSteps() []string {
	return []string{StepBumpCredentialVersion, StepRevokeUser, StepDeleteSessions,
		StepRevokeSession, StepRevokeFamily, StepRevokeJTI}
}

func assertFailClosed503(t *testing.T, err error, wantStep string) {
	t.Helper()
	if err == nil {
		t.Fatal("want fail-closed error, got nil")
	}
	api, ok := err.(*response.APIError)
	if !ok {
		t.Fatalf("error must be exact *response.APIError, got %T: %v", err, err)
	}
	if api.HTTPStatus != http.StatusServiceUnavailable || api.Code != response.CodeStateUnavailable {
		t.Fatalf("want 503 STATE_UNAVAILABLE, got %d/%s", api.HTTPStatus, api.Code)
	}
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("error must wrap ErrUnavailable: %v", err)
	}
	if details, ok := api.Details.(map[string]any); !ok || details["step"] != wantStep {
		t.Fatalf("details step = %v, want %s", api.Details, wantStep)
	}
}

func TestRevokeOrder(t *testing.T) {
	sink := NewMemorySink()
	reporter := NewMemoryReporter()
	svc := New(sink, reporter, time.Hour)
	if err := svc.Revoke(context.Background(), fullScope()); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if got := sink.Steps(); !reflect.DeepEqual(got, accountSteps()) {
		t.Fatalf("steps = %v, want %v", got, accountSteps())
	}
	if len(reporter.Snapshot()) != 0 {
		t.Fatalf("unexpected degradations: %+v", reporter.Snapshot())
	}
}

func TestRevokeCriticalFailureIsFailClosed(t *testing.T) {
	sink := NewMemorySink()
	down := errors.New("redis down")
	sink.SetFail(StepRevokeUser, down)
	reporter := NewMemoryReporter()
	svc := New(sink, reporter, time.Hour)

	err := svc.Revoke(context.Background(), fullScope())
	assertFailClosed503(t, err, StepRevokeUser)
	if got := sink.Steps(); !reflect.DeepEqual(got, []string{StepBumpCredentialVersion, StepRevokeUser}) {
		t.Fatalf("critical failure must stop immediately, steps = %v", got)
	}
	if len(reporter.Snapshot()) != 0 {
		t.Fatal("critical failure must be returned, not degraded")
	}
}

func TestRevokeSecondaryFailureIsAggregatedInternally(t *testing.T) {
	sink := NewMemorySink()
	sink.SetFail(StepDeleteSessions, errors.New("sso down"))
	reporter := NewMemoryReporter()
	svc := New(sink, reporter, time.Hour)

	if err := svc.Revoke(context.Background(), Scope{TenantID: "t1", UserID: "u1", Target: TargetAccount}); err != nil {
		t.Fatalf("invariant established; caller must see nil, got %v", err)
	}
	if got := sink.Steps(); !reflect.DeepEqual(got, []string{StepBumpCredentialVersion, StepRevokeUser, StepDeleteSessions}) {
		t.Fatalf("steps = %v", got)
	}
	events := reporter.Snapshot()
	if len(events) != 1 || events[0].Step != StepDeleteSessions {
		t.Fatalf("degradation must be recorded inside module, got %+v", events)
	}
}

func TestRevokeTriesAllSecondaryStepsAfterFailure(t *testing.T) {
	sink := NewMemorySink()
	sink.SetFail(StepDeleteSessions, errors.New("sso down"))
	sink.SetFail(StepRevokeJTI, errors.New("redis jti down"))
	reporter := NewMemoryReporter()
	svc := New(sink, reporter, time.Hour)

	if err := svc.Revoke(context.Background(), fullScope()); err != nil {
		t.Fatalf("secondary failures must not reach caller, got %v", err)
	}
	if got := sink.Steps(); !reflect.DeepEqual(got, accountSteps()) {
		t.Fatalf("all secondary steps must be attempted, steps = %v", got)
	}
	events := reporter.Snapshot()
	if len(events) != 2 || events[0].Step != StepDeleteSessions || events[1].Step != StepRevokeJTI {
		t.Fatalf("both degradations must be recorded, got %+v", events)
	}
}

func TestRevokeJTIOnlyCritical(t *testing.T) {
	sink := NewMemorySink()
	sink.SetFail(StepRevokeJTI, errors.New("redis down"))
	svc := New(sink, NewMemoryReporter(), time.Hour)
	err := svc.Revoke(context.Background(), Scope{TenantID: "t1", JTI: "j1", Target: TargetToken, Reason: ReasonLogout})
	assertFailClosed503(t, err, StepRevokeJTI)
	if got := sink.Steps(); !reflect.DeepEqual(got, []string{StepRevokeJTI}) {
		t.Fatalf("jti-only critical failure must stop before cleanup, steps = %v", got)
	}
}

func TestRevokeInvalidScopeFailClosed(t *testing.T) {
	svc := New(NewMemorySink(), NewMemoryReporter(), time.Hour)
	for _, scope := range []Scope{
		{UserID: "u1"},
		{TenantID: "t1"},
		{TenantID: "t1", UserID: "u1", Reason: ReasonLogout},
		{TenantID: "t1", UserID: "u1", Target: TargetSession, Reason: ReasonLogout},
	} {
		err := svc.Revoke(context.Background(), scope)
		assertFailClosed503(t, err, "validate")
	}
}

func TestRevokeNilSinkFailClosed(t *testing.T) {
	svc := New(nil, NewMemoryReporter(), time.Hour)
	err := svc.Revoke(context.Background(), fullScope())
	assertFailClosed503(t, err, StepBumpCredentialVersion)
}

func TestRevokeIsIdempotent(t *testing.T) {
	sink := NewMemorySink()
	svc := New(sink, NewMemoryReporter(), time.Hour)
	ctx := context.Background()
	scope := fullScope()
	if err := svc.Revoke(ctx, scope); err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(ctx, scope); err != nil {
		t.Fatal(err)
	}
	want := append(accountSteps(), accountSteps()...)
	if got := sink.Steps(); !reflect.DeepEqual(got, want) {
		t.Fatalf("idempotent revoke steps = %v, want %v", got, want)
	}
}

// 以下为既有「删除测试」的可执行对应物，语义按 C3 显式范围更新。

func TestDeletionFailOpenCannotBeReintroduced(t *testing.T) {
	sink := NewMemorySink()
	sink.SetFail(StepRevokeUser, errors.New("redis down"))
	svc := New(sink, NewMemoryReporter(), time.Hour)
	if err := svc.Revoke(context.Background(), fullScope()); err == nil {
		t.Fatal("fail-open reintroduction detected: critical failure returned nil")
	}
}

func TestDeletionSecondaryErrorsNotSurfaced(t *testing.T) {
	sink := NewMemorySink()
	sink.SetFail(StepRevokeSession, errors.New("sso down"))
	svc := New(sink, NewMemoryReporter(), time.Hour)
	if err := svc.Revoke(context.Background(), fullScope()); err != nil {
		t.Fatalf("secondary error surfaced to caller: %v", err)
	}
}

func TestDeletionMemoryAdaptersExist(t *testing.T) {
	var _ Sink = NewMemorySink()
	var _ Reporter = NewMemoryReporter()
}
