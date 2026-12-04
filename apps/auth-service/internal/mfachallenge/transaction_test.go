package mfachallenge

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
)

func binding() *authtxn.Binding {
	return &authtxn.Binding{ClientID: "app1", RedirectURI: "https://app.example.com/cb", CodeChallenge: "abc"}
}

// TestTransactionCarriesPendingContext：事务必须完整携带待完成上下文，
// 否则补充因子时就无法知道「已经验证过什么、原认证是什么时候」。
func TestTransactionCarriesPendingContext(t *testing.T) {
	s := NewMemoryStore()
	at := time.Now().Add(-time.Minute).UTC()
	issued, err := s.IssueTransaction(context.Background(), Challenge{
		TenantID: "t_1", UserID: "u1", CredentialVersion: 4,
		Purpose: PurposeEnroll, Methods: []string{"pwd", "recovery"}, AuthTime: at,
		Binding: binding(),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Consume(context.Background(), issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	if got.Purpose != PurposeEnroll || !got.Restricted() {
		t.Fatalf("purpose = %q restricted=%v", got.Purpose, got.Restricted())
	}
	if len(got.Methods) != 2 || got.AuthTime.Unix() != at.Unix() {
		t.Fatalf("challenge = %+v", got)
	}
	if got.Binding == nil || !got.Binding.Matches(*binding()) {
		t.Fatalf("binding = %+v", got.Binding)
	}
	if got.Verified {
		t.Fatal("fresh transaction must not be marked verified")
	}
}

// TestMarkVerifiedMakesResultRecoverable：验证已完成但签发失败时，
// 同一 token 重试必须能取回「已完成」事实，而不是重新验证。
func TestMarkVerifiedMakesResultRecoverable(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()
	issued, err := s.IssueTransaction(ctx, Challenge{
		TenantID: "t_1", UserID: "u1", CredentialVersion: 1, Methods: []string{"pwd"},
	})
	if err != nil {
		t.Fatal(err)
	}
	token := issued.Token
	first, err := s.Consume(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	first.Methods = append(first.Methods, "otp")
	if err := s.MarkVerified(ctx, token, first); err != nil {
		t.Fatal(err)
	}
	recovered, err := s.Consume(ctx, token)
	if err != nil {
		t.Fatalf("recovery consume: %v", err)
	}
	if !recovered.Verified || len(recovered.Methods) != 2 {
		t.Fatalf("recovered = %+v", recovered)
	}
	// 仍然一次性：再取一次即无效。
	if _, err := s.Consume(ctx, token); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("second consume = %v, want ErrInvalidChallenge", err)
	}
}

// TestClearRevokesCompletedTransaction：凭据交付后验证事实不能继续重放。
func TestClearRevokesCompletedTransaction(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()
	issued, err := s.IssueTransaction(ctx, Challenge{TenantID: "t_1", UserID: "u1", CredentialVersion: 1, Methods: []string{"pwd"}})
	if err != nil {
		t.Fatal(err)
	}
	token := issued.Token
	ch, err := s.Consume(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkVerified(ctx, token, ch); err != nil {
		t.Fatal(err)
	}
	if err := s.Clear(ctx, token); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Consume(ctx, token); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("consume after Clear = %v, want ErrInvalidChallenge", err)
	}
}

// TestInspectDoesNotConsume：绑定是非终结动作，必须能在不终结事务的情况下读取。
func TestInspectDoesNotConsume(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()
	issued, err := s.IssueTransaction(ctx, Challenge{
		TenantID: "t_1", UserID: "u1", CredentialVersion: 2, Purpose: PurposeEnroll, Methods: []string{"pwd"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Inspect(ctx, issued.Token)
	if err != nil || got.Purpose != PurposeEnroll {
		t.Fatalf("inspect = %+v, %v", got, err)
	}
	if _, err := s.Consume(ctx, issued.Token); err != nil {
		t.Fatalf("transaction must survive inspection: %v", err)
	}
}

// TestReissuePreservesPurposeAndBinding：失败重签不得把受限事务降级为普通登录事务。
func TestReissuePreservesPurposeAndBinding(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()
	issued, err := s.IssueTransaction(ctx, Challenge{
		TenantID: "t_1", UserID: "u1", CredentialVersion: 1,
		Purpose: PurposeEnroll, Methods: []string{"pwd"}, Binding: binding(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := s.Consume(ctx, issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	ch.Attempts = 1
	next, err := s.Reissue(ctx, ch)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Consume(ctx, next.Token)
	if err != nil {
		t.Fatal(err)
	}
	if got.Purpose != PurposeEnroll || got.Binding == nil || !got.Binding.Matches(*binding()) {
		t.Fatalf("reissued = %+v", got)
	}
}

// TestIssueRejectsEmptySubject：缺少主体的事务不能签发。
func TestIssueRejectsEmptySubject(t *testing.T) {
	s := NewMemoryStore()
	if _, err := s.IssueTransaction(context.Background(), Challenge{TenantID: "t_1"}); err == nil {
		t.Fatal("empty user must be rejected")
	}
}
