package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// capturingAuditRecorder records the audit facts LogoutAll commits. It also
// appends to a shared order log so a test can prove revocation commits before
// the audit fact is written.
type capturingAuditRecorder struct {
	actions  []string
	affected [][]string
	order    *[]string
	err      error
}

func (r *capturingAuditRecorder) Record(_ context.Context, action string, affected []string, fn func(context.Context) error) error {
	if r.order != nil {
		*r.order = append(*r.order, "audit")
	}
	if r.err != nil {
		return r.err
	}
	if fn != nil {
		if err := fn(context.Background()); err != nil {
			return err
		}
	}
	r.actions = append(r.actions, action)
	r.affected = append(r.affected, append([]string(nil), affected...))
	return nil
}

// orderRevocationSink wraps the platform memory sink and records the revoke
// step into the shared order log.
type orderRevocationSink struct {
	*platformcred.MemorySink
	order   *[]string
	reasons []platformcred.Reason
	scopes  []platformcred.Scope
}

func (s *orderRevocationSink) RevokeUser(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	*s.order = append(*s.order, "revoke")
	s.reasons = append(s.reasons, scope.Reason)
	s.scopes = append(s.scopes, scope)
	return s.MemorySink.RevokeUser(ctx, scope, ttl)
}

func withRecorder(r service.AuditRecorder) userServiceOption {
	return func(deps *service.UserServiceDeps) { deps.Recorder = r }
}

func TestLogoutAllRecordsAuditAfterRevocation(t *testing.T) {
	order := []string{}
	rec := &capturingAuditRecorder{order: &order}
	sink := &orderRevocationSink{MemorySink: platformcred.NewMemorySink(), order: &order}
	svc, _, _ := newUserService(
		withScopeResolver(tenantWideResolver()),
		withRevocation(platformcred.New(sink, platformcred.NewMemoryReporter(), time.Hour)),
		withRecorder(rec),
	)
	seed := seedAccount(t, svc)

	if err := svc.LogoutAll(accountCtx(), seed.ID); err != nil {
		t.Fatalf("LogoutAll failed: %v", err)
	}
	if len(rec.actions) != 1 || rec.actions[0] != "user.logout_all" {
		t.Fatalf("audit actions = %v, want [user.logout_all]", rec.actions)
	}
	if len(rec.affected) != 1 || len(rec.affected[0]) != 1 || rec.affected[0][0] != seed.ID {
		t.Fatalf("audit affected = %v, want [[%s]]", rec.affected, seed.ID)
	}
	if len(order) != 2 || order[0] != "revoke" || order[1] != "audit" {
		t.Fatalf("side-effect order = %v, want [revoke audit]", order)
	}
	if len(sink.reasons) != 1 || sink.reasons[0] != platformcred.ReasonLogoutAll {
		t.Fatalf("revocation reasons = %v, want [%s]", sink.reasons, platformcred.ReasonLogoutAll)
	}
	if len(sink.scopes) != 1 || sink.scopes[0].Target != platformcred.TargetAccount {
		t.Fatalf("revocation target = %+v, want TargetAccount", sink.scopes)
	}
}

func TestLogoutAllFailsClosedWhenAuditCannotBeRecorded(t *testing.T) {
	rec := &capturingAuditRecorder{err: errors.New("audit store unavailable")}
	svc, _, _ := newUserService(
		withScopeResolver(tenantWideResolver()),
		withRecorder(rec),
	)
	seed := seedAccount(t, svc)

	err := svc.LogoutAll(accountCtx(), seed.ID)
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeStateUnavailable || apiErr.HTTPStatus != 503 {
		t.Fatalf("want 503 STATE_UNAVAILABLE when audit fails, got %v", err)
	}
}

func TestLogoutAllSkipsAuditWhenRevocationFails(t *testing.T) {
	rec := &capturingAuditRecorder{}
	sink := platformcred.NewMemorySink()
	sink.SetFail(platformcred.StepRevokeUser, errors.New("grpc unavailable"))
	svc, _, _ := newUserService(
		withScopeResolver(tenantWideResolver()),
		withRevocation(platformcred.New(sink, platformcred.NewMemoryReporter(), time.Hour)),
		withRecorder(rec),
	)
	seed := seedAccount(t, svc)

	if err := svc.LogoutAll(accountCtx(), seed.ID); err == nil {
		t.Fatal("LogoutAll must fail when revocation fails")
	}
	if len(rec.actions) != 0 {
		t.Fatalf("audit must not be written when revocation fails: %v", rec.actions)
	}
}
