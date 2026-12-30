package handler

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func loginSubject(generation int64) authn.Context {
	return authn.NewContext("t_1", "u1", generation, time.Now().UTC(), authn.MethodPassword).
		Verified(authn.MethodTOTP, time.Now().UTC(), false)
}

// sessionWasCreated 只看该用户在租户下是否真的多了会话：会话口令是随机值，
// 断言不能依赖任何固定格式的 ID。
func sessionWasCreated(f *completionFixture) bool {
	sessions, err := f.sessions.ListByUser(context.Background(), "t_1", "u1")
	return err == nil && len(sessions) > 0
}

// 密码重置/全局下线在挑战签发后推进代际：旧证据必须被拒绝，不能创建会话。
func TestMFACompletionRejectsStaleEvidence(t *testing.T) {
	f := newCompletionFixture(t)
	c, token := f.challenge(t, mfachallenge.PurposeLogin)
	f.auth.user.CredentialVersion = 2
	_, err := f.complete.Complete(context.Background(), f.ticket, c, token, loginSubject(1), false)
	if err != nil {
		response.Fail(f.writer, err)
	}
	if f.writer.Code != http.StatusUnauthorized || sessionWasCreated(f) {
		t.Fatalf("stale evidence status=%d session=%v body=%s", f.writer.Code, sessionWasCreated(f), f.writer.Body.String())
	}
	if f.auth.decideCalls != 0 || len(*f.steps) != 0 {
		t.Fatalf("stale evidence must not reach policy or delivery: decide=%d steps=%v", f.auth.decideCalls, *f.steps)
	}
}

// 因子验证期间发生代际变化：交付前再次确认，不能把新代际搬到旧证据上。
func TestMFACompletionRejectsGenerationChangedDuringFactorUse(t *testing.T) {
	f := newCompletionFixture(t)
	c, token := f.challenge(t, mfachallenge.PurposeLogin)
	subject := loginSubject(1)
	if err := f.complete.ValidateOriginal(context.Background(), subject); err != nil {
		t.Fatalf("original evidence must be valid before factor use: %v", err)
	}
	f.factors.onVerify = func() { f.auth.user.CredentialVersion = 2 }
	evidence, decision, err := f.complete.Evidence(context.Background(), c, "123456")
	if err != nil || !decision.Complete() {
		t.Fatalf("evidence = %+v %+v %v", evidence, decision, err)
	}
	_, err = f.complete.Complete(context.Background(), f.ticket, c, token, evidence, false)
	if err != nil {
		response.Fail(f.writer, err)
	}
	if f.writer.Code != http.StatusUnauthorized || sessionWasCreated(f) {
		t.Fatalf("changed generation status=%d session=%v", f.writer.Code, sessionWasCreated(f))
	}
}

func TestMFACompletionUnavailableAccountFailsClosed(t *testing.T) {
	f := newCompletionFixture(t)
	c, token := f.challenge(t, mfachallenge.PurposeLogin)
	f.auth.userErr = response.NewAPIError(response.CodeStateUnavailable, "account state unknown", nil)
	_, err := f.complete.Complete(context.Background(), f.ticket, c, token, loginSubject(1), false)
	if err != nil {
		response.Fail(f.writer, err)
	}
	if f.writer.Code != http.StatusServiceUnavailable || sessionWasCreated(f) {
		t.Fatalf("unavailable account status=%d session=%v", f.writer.Code, sessionWasCreated(f))
	}
}

// 已确认认证器绑定是唯一允许的代际转换；它必须在完成模块内部生效。
func TestMFAEnrollmentConfirmationOwnsGenerationTransition(t *testing.T) {
	f := newCompletionFixture(t)
	c, token := f.challenge(t, mfachallenge.PurposeEnroll)
	f.factors.onConfirm = func() { f.auth.user.CredentialVersion = 2 }
	delivery, err := f.complete.ConfirmEnrollment(context.Background(), f.ticket, c, token, "123456", false)
	if err != nil {
		t.Fatal(err)
	}
	writeLoginDelivery(f.writer, delivery, map[string]any{"verified": true})
	if f.writer.Code != http.StatusOK || !sessionWasCreated(f) {
		t.Fatalf("confirmed enrollment status=%d session=%v body=%s", f.writer.Code, sessionWasCreated(f), f.writer.Body.String())
	}
	if len(f.auth.decided) != 1 || f.auth.decided[0].CredentialVersion != 2 {
		t.Fatalf("confirmed enrollment must decide with the new generation: %+v", f.auth.decided)
	}
}

func TestMFAOrdinaryCompletionKeepsOriginalGeneration(t *testing.T) {
	f := newCompletionFixture(t)
	c, token := f.challenge(t, mfachallenge.PurposeLogin)
	f.auth.user.CredentialVersion = 3
	subject := authn.NewContext("t_1", "u1", 3, time.Now().UTC(), authn.MethodPassword).
		Verified(authn.MethodTOTP, time.Now().UTC(), false)
	if _, err := f.complete.Complete(context.Background(), f.ticket, c, token, subject, false); err != nil {
		t.Fatal(err)
	}
	if len(f.auth.decided) != 1 || f.auth.decided[0].CredentialVersion != 3 {
		t.Fatalf("original generation lost: %+v", f.auth.decided)
	}
}

// R14：会话路径确认认证器递增代际后，轮换当前会话并清理同用户旧代际会话记录。
func TestMFASessionConfirmationRotatesAndPrunesStaleSessions(t *testing.T) {
	f := newCompletionFixture(t)
	ctx := context.Background()
	baseCtx := domain.WithCredentialVersion(
		authn.WithContext(ctx, authn.NewContext("t_1", "u1", 1, time.Now().UTC(), authn.MethodPassword)), 1)
	base, err := f.sessions.Create(baseCtx, "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.sessions.Create(baseCtx, "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f.factors.onConfirm = func() { f.auth.user.CredentialVersion = 2 }
	reissued, err := f.complete.ConfirmSession(ctx, base, "", "123456", false)
	if err != nil {
		t.Fatalf("ConfirmSession: %v", err)
	}
	if reissued.Issued.Session.ID == base.ID {
		t.Fatal("confirmation must rotate the session token")
	}
	if reissued.Issued.Session.CredentialVersion != 2 {
		t.Fatalf("new session generation = %d, want 2", reissued.Issued.Session.CredentialVersion)
	}
	if _, err := f.sessions.Get(ctx, "t_1", base.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("previous session must be retired after confirmation, got %v", err)
	}
	if _, err := f.sessions.Get(ctx, "t_1", other.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("stale-generation session record must be pruned, got %v", err)
	}
	if _, err := f.sessions.Get(ctx, "t_1", reissued.Issued.Session.ID); err != nil {
		t.Fatalf("rotated session must be usable: %v", err)
	}
}
