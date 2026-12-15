package accountrecovery

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type scriptedThrottle struct {
	calls map[string]int
	deny  map[string]bool
	fail  map[string]bool
}

func newScriptedThrottle() *scriptedThrottle {
	return &scriptedThrottle{
		calls: map[string]int{}, deny: map[string]bool{}, fail: map[string]bool{},
	}
}

type requiredCaptcha struct{}

func (requiredCaptcha) Require(context.Context, *tenantadmission.Admission, []captcha.Kind, captcha.Input) error {
	return captcha.RequiredError([]captcha.Kind{captcha.KindBehavior})
}

func (f *scriptedThrottle) Allow(_ context.Context, scope, identity string) (bool, error) {
	key := scope + ":" + identity
	f.calls[key]++
	if f.fail[key] {
		return false, errors.New("redis down")
	}
	return !f.deny[key], nil
}

func TestNormalizeIdentifierRemovesCaseAndSpaces(t *testing.T) {
	if got := normalizeIdentifier("  Alice @Example.com  "); got != "alice@example.com" {
		t.Fatalf("normalizeIdentifier = %q", got)
	}
	if got := normalizeIdentifier("  Alice\tSmith "); got != "alicesmith" {
		t.Fatalf("normalizeIdentifier = %q", got)
	}
}

func TestRecoveryThrottlesIdentifierAndTenantIndependently(t *testing.T) {
	for _, tc := range []struct {
		name      string
		denyKey   string
		wantScope string
	}{
		{"identifier", ScopeIdentifier + ":t1:alice@example.com", ScopeIdentifier},
		{"tenant", ScopeTenant + ":t1", ScopeTenant},
	} {
		t.Run(tc.name, func(t *testing.T) {
			users := newTestUsers()
			users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
			svc, mailer, store, _ := newTestService(users)
			counting := &saveCountingStore{Store: store}
			svc.store = counting
			throttle := newScriptedThrottle()
			throttle.deny[tc.denyKey] = true
			svc.throttle = throttle

			err := svc.RequestReset(domain.WithTenant(context.Background(), "t1"), resetReq("alice@example.com"))
			var apiErr *response.APIError
			if !errors.As(err, &apiErr) || apiErr.Code != response.CodeTooManyRequests {
				t.Fatalf("expected 429, got %v", err)
			}
			details, _ := apiErr.Details.(map[string]any)
			if details["scope"] != tc.wantScope {
				t.Fatalf("scope = %v, want %s", details["scope"], tc.wantScope)
			}
			if mailer.Count() != 0 {
				t.Fatalf("throttled request must not send email, got %d", mailer.Count())
			}
			if counting.saves != 0 {
				t.Fatalf("throttled request must not issue token, saves=%d", counting.saves)
			}
		})
	}
}

func TestRecoveryThrottleIsScopedPerTenant(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, _, _, _ := newTestService(users)
	svc.minWait = 0
	throttle := newScriptedThrottle()
	throttle.deny[ScopeIdentifier+":t1:alice@example.com"] = true
	svc.throttle = throttle

	err := svc.RequestReset(domain.WithTenant(context.Background(), "t1"), resetReq("alice@example.com"))
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeTooManyRequests {
		t.Fatalf("tenant t1 expected 429, got %v", err)
	}
	if err := svc.RequestReset(domain.WithTenant(context.Background(), "t2"), resetReq("alice@example.com")); err != nil {
		t.Fatalf("tenant t2 must not be throttled by t1 quota: %v", err)
	}
	if throttle.calls[ScopeIdentifier+":t2:alice@example.com"] != 1 {
		t.Fatalf("tenant t2 identifier key not counted: %v", throttle.calls)
	}

	throttle.deny[ScopeIdentifier+":t3:alice@example.com"] = true
	if err := svc.ResendVerification(domain.WithTenant(context.Background(), "t3"), ResendRequest{Identifier: "alice@example.com"}); !errors.As(err, &apiErr) || apiErr.Code != response.CodeTooManyRequests {
		t.Fatalf("resend t3 expected 429, got %v", err)
	}
	if err := svc.ResendVerification(domain.WithTenant(context.Background(), "t4"), ResendRequest{Identifier: "alice@example.com"}); err != nil {
		t.Fatalf("resend t4 must not be throttled by t3 quota: %v", err)
	}
}

func TestRecoveryThrottleFailureIsFailClosed(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, mailer, store, _ := newTestService(users)
	counting := &saveCountingStore{Store: store}
	svc.store = counting
	throttle := newScriptedThrottle()
	throttle.fail[ScopeIdentifier+":t1:alice@example.com"] = true
	svc.throttle = throttle

	err := svc.RequestReset(domain.WithTenant(context.Background(), "t1"), resetReq("alice@example.com"))
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeStateUnavailable {
		t.Fatalf("limiter failure must be 503, got %v", err)
	}
	if counting.saves != 0 || mailer.Count() != 0 {
		t.Fatalf("failed limiter must not issue token or send mail")
	}
}

func TestCaptchaRequiredDoesNotConsumeRecoveryThrottle(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, _, _, _ := newTestService(users)
	throttle := newScriptedThrottle()
	svc.throttle = throttle
	svc.captchas = requiredCaptcha{}
	ctx := domain.WithTenant(context.Background(), "t1")

	for name, run := range map[string]func() error{
		"reset": func() error { return svc.RequestReset(ctx, resetReq("alice@example.com")) },
		"resend": func() error {
			return svc.ResendVerification(ctx, ResendRequest{Identifier: "alice@example.com"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := run()
			var apiErr *response.APIError
			if !errors.As(err, &apiErr) || apiErr.Code != response.CodeCaptchaRequired {
				t.Fatalf("expected CAPTCHA_REQUIRED, got %v", err)
			}
			if len(throttle.calls) != 0 {
				t.Fatalf("captcha gate must run before throttle, calls=%v", throttle.calls)
			}
		})
	}
}

func TestRecoveryWithoutThrottleFailsAtConstruction(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("recovery module accepted a missing limiter")
		}
	}()
	_ = NewService(Deps{})
}

func TestNoChannelStillIssuesDecoyToken(t *testing.T) {
	users := newTestUsers()
	svc, mailer, store, _ := newTestService(users)
	counting := &saveCountingStore{Store: store}
	svc.store = counting
	svc.minWait = 0

	if err := svc.RequestReset(domain.WithTenant(context.Background(), "t1"), resetReq("nobody@example.com")); err != nil {
		t.Fatalf("unknown account must return unified success: %v", err)
	}
	if counting.saves != 1 {
		t.Fatalf("decoy token writes = %d, want 1", counting.saves)
	}
	if counting.ttl != DecoyTTL {
		t.Fatalf("decoy TTL = %v, want %v", counting.ttl, DecoyTTL)
	}
	if mailer.Count() != 0 {
		t.Fatalf("decoy must not publish a notification, got %d", mailer.Count())
	}
}

type failingPublisher struct{}

func (failingPublisher) Publish(context.Context, string, mq.Event) error {
	return errors.New("queue unavailable")
}

func auditFacts(t *testing.T, queue *notify.NoopQueue) map[string]string {
	t.Helper()
	facts := map[string]string{}
	for _, event := range queue.Events {
		if event.Type != mq.EventAuditLogged {
			continue
		}
		var audit notify.AuditEvent
		if err := json.Unmarshal(event.Payload, &audit); err != nil {
			t.Fatal(err)
		}
		facts[audit.Action] = audit.Outcome
	}
	return facts
}

func TestDeliveryFailureDoesNotRecordSuccess(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, _, _, _ := newTestService(users)
	queue := &notify.NoopQueue{}
	svc.publisher, svc.auditor = failingPublisher{}, notify.NewAuditor(queue)
	svc.minWait = 0

	if err := svc.RequestReset(domain.WithTenant(context.Background(), "t1"), resetReq("alice@example.com")); err != nil {
		t.Fatalf("delivery failure must stay hidden from public response: %v", err)
	}
	facts := auditFacts(t, queue)
	if facts["account.recovery_requested"] != "accepted" {
		t.Fatalf("request acceptance missing: %v", facts)
	}
	if facts["account.recovery_delivery"] != "failure" {
		t.Fatalf("delivery failure must be audited as failure: %v", facts)
	}
	for _, event := range queue.Events {
		if string(event.Payload) == "" {
			t.Fatal("empty audit payload")
		}
	}
}

func TestVerificationDeliveryFailureDoesNotRecordSuccess(t *testing.T) {
	users := newTestUsers()
	u := activeUser("u1", "alice@example.com", "Old!Pass123")
	u.EmailVerifiedAt = nil
	users.add(u)
	svc, _, _, _ := newTestService(users)
	queue := &notify.NoopQueue{}
	svc.publisher, svc.auditor = failingPublisher{}, notify.NewAuditor(queue)
	svc.minWait = 0

	if err := svc.RequestVerification(context.Background(), "t1", "u1", "alice@example.com"); err != nil {
		t.Fatalf("delivery failure must stay hidden from public response: %v", err)
	}
	facts := auditFacts(t, queue)
	if facts["account.verification_requested"] != "accepted" || facts["account.verification_sent"] != "failure" {
		t.Fatalf("verification audit must separate acceptance from delivery: %v", facts)
	}
}

type slowStore struct {
	Store
	delay time.Duration
}

func (s *slowStore) Issue(ctx context.Context, tenantID string, p Purpose, hash, userID string, ttl time.Duration) error {
	time.Sleep(s.delay)
	return s.Store.Issue(ctx, tenantID, p, hash, userID, ttl)
}

func TestUniformDoesNotPadWhenWorkExceedsMinWait(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, _, store, _ := newTestService(users)
	slow := &slowStore{Store: store, delay: 25 * time.Millisecond}
	svc.store = slow
	svc.minWait = time.Millisecond
	ctx := domain.WithTenant(context.Background(), "t1")

	durations := map[string]time.Duration{}
	for _, id := range []string{"alice@example.com", "nobody@example.com"} {
		start := time.Now()
		if err := svc.RequestReset(ctx, resetReq(id)); err != nil {
			t.Fatalf("RequestReset(%s): %v", id, err)
		}
		durations[id] = time.Since(start)
	}
	for id, d := range durations {
		if d < slow.delay {
			t.Fatalf("%s: duration %v shorter than storage work %v", id, d, slow.delay)
		}
		if d > 60*time.Millisecond {
			t.Fatalf("%s: duration %v unexpectedly padded beyond storage work", id, d)
		}
	}
}

var _ Throttle = (*ratelimit.Limiter)(nil)

type recordingGate struct {
	calls int
	adms  []*tenantadmission.Admission
	err   error
}

func (g *recordingGate) Require(_ context.Context, adm *tenantadmission.Admission, _ []captcha.Kind, _ captcha.Input) error {
	g.calls++
	g.adms = append(g.adms, adm)
	return g.err
}

func TestCaptchaRunsBeforeAccountLookupWithUniformError(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, _, store, _ := newTestService(users)
	counting := &saveCountingStore{Store: store}
	svc.store = counting
	gate := &recordingGate{err: response.NewAPIError(response.CodeValidation, "invalid or expired captcha", nil)}
	svc.captchas = gate
	svc.minWait = 0
	ctx := domain.WithTenant(context.Background(), "t1")

	var first, second error
	for _, id := range []string{"alice@example.com", "nobody@example.com"} {
		err := svc.RequestReset(ctx, resetReq(id))
		var apiErr *response.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation || apiErr.Message != "invalid or expired captcha" {
			t.Fatalf("%s: captcha failure must be uniform 400, got %v", id, err)
		}
		if first == nil {
			first = err
		} else {
			second = err
		}
	}
	if first.Error() != second.Error() {
		t.Fatal("captcha errors differed by account existence")
	}
	if gate.calls != 2 {
		t.Fatalf("captcha checks = %d, want 2", gate.calls)
	}
	if counting.saves != 0 {
		t.Fatalf("captcha failure must precede token issue, saves=%d", counting.saves)
	}
}

func TestCaptchaModeComesFromTenantConfig(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaBehaviorEnabled = true
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	svc, _, _, _ := newTestServiceWithAdmission(users, adm)
	gate := &recordingGate{}
	svc.captchas = gate
	svc.minWait = 0

	if err := svc.RequestReset(domain.WithTenant(context.Background(), "t1"), resetReq("alice@example.com")); err != nil {
		t.Fatal(err)
	}
	if len(gate.adms) != 1 || !gate.adms[0].Config().Auth.CaptchaBehaviorEnabled {
		t.Fatalf("captcha must receive the admitted context with behavior enabled, got %v", gate.adms)
	}
}

func TestMissingCaptchaGateFailsAtConstruction(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("recovery module accepted a missing captcha gate")
		}
	}()
	_ = NewService(Deps{})
}
