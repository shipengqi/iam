package accountrecovery

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func extractVerificationToken(t *testing.T, mailer *mail.NoopMailer) string {
	t.Helper()
	if mailer.Count() == 0 {
		t.Fatal("verification email missing")
	}
	body := mailer.Messages[mailer.Count()-1].Body
	const marker = "token="
	idx := strings.Index(body, marker)
	if idx < 0 {
		t.Fatal("verification email missing token")
	}
	token := body[idx+len(marker):]
	if end := strings.IndexAny(token, "\"&< "); end >= 0 {
		token = token[:end]
	}
	return token
}

func verificationFixture(t *testing.T) (*Service, *testUsers, *domain.User, context.Context, string) {
	t.Helper()
	users := newTestUsers()
	user := activeUser("u1", "alice@example.com", "Old!Pass123")
	user.EmailVerifiedAt = nil
	users.add(user)
	svc, mailer, _, _ := newTestService(users)
	ctx := domain.WithTenant(context.Background(), "t1")
	if err := svc.RequestVerification(ctx, "t1", "u1", user.Email); err != nil {
		t.Fatal(err)
	}
	return svc, users, user, ctx, extractVerificationToken(t, mailer)
}

type emailVerifyWriter struct {
	*testUsers
	fail    bool
	updates int
}

func (w *emailVerifyWriter) UpdateEmailVerified(ctx context.Context, tenantID, userID, email string) error {
	if w.fail {
		return errors.New("account database unavailable")
	}
	w.updates++
	return w.testUsers.UpdateEmailVerified(ctx, tenantID, userID, email)
}

type uncertainVerifyCompletion struct {
	Completion
	failBefore, loseResponse bool
}

func (c *uncertainVerifyCompletion) VerifyEmail(ctx context.Context, change EmailVerifyChange) (EmailVerifyOutcome, error) {
	if c.failBefore {
		c.failBefore = false
		return EmailVerifyOutcome{}, response.NewAPIError(response.CodeStateUnavailable, "database unavailable", nil)
	}
	result, err := c.Completion.VerifyEmail(ctx, change)
	if err == nil && c.loseResponse {
		c.loseResponse = false
		return EmailVerifyOutcome{}, response.NewAPIError(response.CodeStateUnavailable, "commit outcome unavailable", nil)
	}
	return result, err
}

// R13 回归：数据库失败不得提前消费验证令牌，修正后同一链接仍可完成验证。
func TestVerifyEmailDatabaseFailurePreservesToken(t *testing.T) {
	svc, users, user, ctx, token := verificationFixture(t)
	writer := &emailVerifyWriter{testUsers: users, fail: true}
	svc.completion = NewMemoryCompletion(users, writer)

	assertRecoveryUnavailable(t, svc.VerifyEmail(ctx, token))
	if user.EmailVerifiedAt != nil || writer.updates != 0 {
		t.Fatal("failed database write changed verification state")
	}

	writer.fail = false
	if err := svc.VerifyEmail(ctx, token); err != nil {
		t.Fatalf("retry after database recovered: %v", err)
	}
	if user.EmailVerifiedAt == nil || writer.updates != 1 {
		t.Fatalf("retry did not commit exactly once: verified=%v updates=%d", user.EmailVerifiedAt, writer.updates)
	}
}

func TestVerifyEmailRetriesUnavailableAndUnknownCompletion(t *testing.T) {
	for _, committed := range []bool{false, true} {
		name := "uncommitted"
		if committed {
			name = "committed-response-lost"
		}
		t.Run(name, func(t *testing.T) {
			svc, users, user, ctx, token := verificationFixture(t)
			writer := &emailVerifyWriter{testUsers: users}
			completion := NewMemoryCompletion(users, writer)
			svc.completion = &uncertainVerifyCompletion{
				Completion: completion,
				failBefore: !committed, loseResponse: committed,
			}
			assertRecoveryUnavailable(t, svc.VerifyEmail(ctx, token))
			if (user.EmailVerifiedAt != nil) != committed {
				t.Fatalf("unexpected partial state: verified=%v", user.EmailVerifiedAt != nil)
			}
			// Drop the transient wrapper; the durable completion state remains.
			svc.completion = completion
			if err := svc.VerifyEmail(ctx, token); err != nil {
				t.Fatalf("same-token retry: %v", err)
			}
			if user.EmailVerifiedAt == nil || writer.updates != 1 {
				t.Fatalf("retry duplicated or lost commit: verified=%v updates=%d", user.EmailVerifiedAt, writer.updates)
			}
		})
	}
}

func TestVerifyEmailConcurrentIdenticalRequestsCommitOnce(t *testing.T) {
	svc, users, user, ctx, token := verificationFixture(t)
	writer := &emailVerifyWriter{testUsers: users}
	svc.completion = NewMemoryCompletion(users, writer)

	const requests = 6
	results := make(chan error, requests)
	var wg sync.WaitGroup
	for i := 0; i < requests; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); results <- svc.VerifyEmail(ctx, token) }()
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if user.EmailVerifiedAt == nil || writer.updates != 1 {
		t.Fatalf("concurrent requests committed %d times", writer.updates)
	}
}

// 同一令牌只能恢复已完成结果，不能在改绑后验证新邮箱或重复变更。
func TestVerifyEmailReplayRejectsReboundEmail(t *testing.T) {
	svc, _, user, ctx, token := verificationFixture(t)
	if err := svc.VerifyEmail(ctx, token); err != nil {
		t.Fatal(err)
	}
	user.Email = "new@example.com"
	user.EmailVerifiedAt = nil

	err := svc.VerifyEmail(ctx, token)
	var api *response.APIError
	if !errors.As(err, &api) || api.Code != response.CodeValidation {
		t.Fatalf("old token after rebind = %v, want validation error", err)
	}
	if user.EmailVerifiedAt != nil {
		t.Fatal("old token verified the rebound email")
	}
}

func TestVerifyEmailReplayChecksCurrentAccountState(t *testing.T) {
	for _, state := range []string{"suspended", "deleted"} {
		t.Run(state, func(t *testing.T) {
			svc, users, user, ctx, token := verificationFixture(t)
			if err := svc.VerifyEmail(ctx, token); err != nil {
				t.Fatal(err)
			}
			switch state {
			case "suspended":
				user.Status = domain.AccountSuspended
			case "deleted":
				delete(users.byID, user.ID)
			}
			if err := svc.VerifyEmail(ctx, token); err == nil {
				t.Fatal("obsolete completion acknowledged")
			}
		})
	}
}

func TestVerifyEmailExpiredAndSupersededLinksCannotRecoverResult(t *testing.T) {
	t.Run("expired", func(t *testing.T) {
		svc, _, user, ctx, token := verificationFixture(t)
		backend := onetime.NewMemoryBackend()
		store := NewStore(onetime.New(backend, onetime.DefaultMaxAttempts))
		subject := encodeEmailVerifySubject(user.ID, user.Email)
		if err := store.Issue(ctx, "t1", PurposeEmailVerify, HashToken(token), subject, time.Minute); err != nil {
			t.Fatal(err)
		}
		svc.store = store
		if err := svc.VerifyEmail(ctx, token); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(subject)
		backend.SetAt(redisKey("t1", PurposeEmailVerify, HashToken(token)), raw, time.Now().Add(-time.Second))
		if err := svc.VerifyEmail(ctx, token); err == nil {
			t.Fatal("expired verification authority recovered a result")
		}
	})
	t.Run("superseded", func(t *testing.T) {
		svc, _, user, ctx, token := verificationFixture(t)
		if err := svc.VerifyEmail(ctx, token); err != nil {
			t.Fatal(err)
		}
		if err := svc.store.Issue(ctx, "t1", PurposeEmailVerify, HashToken("replacement-"+token),
			encodeEmailVerifySubject(user.ID, user.Email), time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := svc.VerifyEmail(ctx, token); err == nil {
			t.Fatal("superseded verification authority recovered a result")
		}
	})
}

func TestVerifyEmailRejectsTokenWithoutBoundEmail(t *testing.T) {
	users := newTestUsers()
	user := activeUser("u1", "alice@example.com", "Old!Pass123")
	user.EmailVerifiedAt = nil
	users.add(user)
	svc, _, _, _ := newTestService(users)
	ctx := domain.WithTenant(context.Background(), "t1")
	token := "unbound-verification-token"
	if err := svc.store.Issue(ctx, "t1", PurposeEmailVerify, HashToken(token), user.ID, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := svc.VerifyEmail(ctx, token); err == nil {
		t.Fatal("token without bound email must be rejected")
	}
	if user.EmailVerifiedAt != nil {
		t.Fatal("unbound token verified current email")
	}
}
