package authtxn_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func store() authtxn.Store {
	return authtxn.New(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
}

func subject() authn.Context {
	return authn.NewContext("t_1", "u1", 2, time.Now().UTC(), authn.MethodPassword)
}

func binding() authtxn.Binding {
	return authtxn.Binding{
		ClientID: "app1", RedirectURI: "https://app.example.com/cb", ResponseType: "code",
		Scope: "openid profile", State: "st", Nonce: "n1",
		CodeChallenge: "challenge", CodeChallengeMethod: "S256", Resource: "iam-userinfo",
	}
}

func TestIssueThenTakeOnce(t *testing.T) {
	s := store()
	ctx := context.Background()
	token, err := s.Issue(ctx, authtxn.Transaction{Subject: subject(), Binding: binding()})
	if err != nil || token == "" {
		t.Fatalf("issue = %q, %v", token, err)
	}
	txn, err := s.Take(ctx, token)
	if err != nil {
		t.Fatalf("take: %v", err)
	}
	if txn.Subject.UserID != "u1" || !txn.Binding.Matches(binding()) {
		t.Fatalf("transaction = %+v", txn)
	}
	if _, err := s.Take(ctx, token); !errors.Is(err, authtxn.ErrInvalidTransaction) {
		t.Fatalf("second take = %v, want ErrInvalidTransaction", err)
	}
}

// TestRejectsIncompleteContext 守护：没有可信主体或绑定的事务不能签发，
// 否则授权端点会拿到一份无法校验的「已完成认证」。
func TestRejectsIncompleteContext(t *testing.T) {
	s := store()
	ctx := context.Background()
	if _, err := s.Issue(ctx, authtxn.Transaction{Binding: binding()}); apiCode(t, err) != response.CodeValidation {
		t.Fatalf("missing subject error = %v", err)
	}
	if _, err := s.Issue(ctx, authtxn.Transaction{Subject: subject()}); apiCode(t, err) != response.CodeValidation {
		t.Fatalf("missing binding error = %v", err)
	}
}

// TestStorageFailureIs503：事务存储不可用时必须 503，绝不伪装成「事务不存在」。
func TestStorageFailureIs503(t *testing.T) {
	s := authtxn.New(onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts))
	token, err := s.Issue(context.Background(), authtxn.Transaction{Subject: subject(), Binding: binding()})
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	_, err = s.Take(context.Background(), token)
	if apiCode(t, err) != response.CodeStateUnavailable {
		t.Fatalf("conflict on take = %v, want 503", err)
	}
	if errors.Is(err, authtxn.ErrInvalidTransaction) {
		t.Fatal("storage failure must never be reported as an invalid transaction")
	}
}

func TestBindingMatchesRejectsEveryField(t *testing.T) {
	base := binding()
	edits := []func(*authtxn.Binding){
		func(b *authtxn.Binding) { b.ClientID = "other" },
		func(b *authtxn.Binding) { b.RedirectURI = "https://evil.example.com/cb" },
		func(b *authtxn.Binding) { b.ResponseType = "token" },
		func(b *authtxn.Binding) { b.Scope = "openid" },
		func(b *authtxn.Binding) { b.State = "other" },
		func(b *authtxn.Binding) { b.Nonce = "other" },
		func(b *authtxn.Binding) { b.CodeChallenge = "other" },
		func(b *authtxn.Binding) { b.CodeChallengeMethod = "plain" },
		func(b *authtxn.Binding) { b.Resource = "iam-admin" },
	}
	for i, edit := range edits {
		other := base
		edit(&other)
		if base.Matches(other) {
			t.Fatalf("edit %d must break the binding match", i)
		}
	}
	if !base.Matches(binding()) {
		t.Fatal("identical bindings must match")
	}
}

func apiCode(t *testing.T, err error) string {
	t.Helper()
	var api *response.APIError
	if !errors.As(err, &api) {
		t.Fatalf("not an *APIError: %v", err)
	}
	return api.Code
}
