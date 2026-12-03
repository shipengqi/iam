package authn

import (
	"errors"
	"testing"
	"time"
)

func completionSubject(generation int64) Context {
	return NewContext("t_1", "u1", generation, time.Now().UTC(), MethodPassword).
		Verified(MethodTOTP, time.Now().UTC(), false)
}

func TestCompletionAuthorizeOriginal(t *testing.T) {
	completion := Completion{}
	subject := completionSubject(2)
	if err := completion.AuthorizeOriginal(subject, AccountState{CredentialVersion: 2, Active: true}); err != nil {
		t.Fatalf("matching generation must be accepted: %v", err)
	}
	for _, tc := range []struct {
		name  string
		state AccountState
	}{
		{"newer generation", AccountState{CredentialVersion: 3, Active: true}},
		{"older generation", AccountState{CredentialVersion: 1, Active: true}},
		{"inactive account", AccountState{CredentialVersion: 2, Active: false}},
		{"unreadable generation", AccountState{CredentialVersion: 0, Active: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := completion.AuthorizeOriginal(subject, tc.state); !errors.Is(err, ErrStaleEvidence) {
				t.Fatalf("want stale evidence, got %v", err)
			}
		})
	}
	if err := completion.AuthorizeOriginal(completionSubject(0), AccountState{CredentialVersion: 0, Active: true}); !errors.Is(err, ErrStaleEvidence) {
		t.Fatalf("missing original generation must be rejected: %v", err)
	}
}

func TestCompletionKeepsOriginalGenerationWithoutTransition(t *testing.T) {
	completion := Completion{}
	subject := completionSubject(4)
	got, err := completion.Completed(subject, AccountState{CredentialVersion: 4, Active: true}, false)
	if err != nil || got.CredentialVersion != 4 {
		t.Fatalf("ordinary completion = %+v, %v", got, err)
	}
	_, err = completion.Completed(subject, AccountState{CredentialVersion: 5, Active: true}, false)
	if !errors.Is(err, ErrStaleEvidence) {
		t.Fatalf("generation changed during completion must be rejected, got %v", err)
	}
}

func TestCompletionTransitionIsExplicit(t *testing.T) {
	completion := Completion{}
	subject := completionSubject(1)
	got, err := completion.Completed(subject, AccountState{CredentialVersion: 2, Active: true}, true)
	if err != nil || got.CredentialVersion != 2 {
		t.Fatalf("confirmed transition = %+v, %v", got, err)
	}
	if subject.CredentialVersion != 1 {
		t.Fatal("completion must not mutate the caller's evidence")
	}
	if _, err := completion.Completed(subject, AccountState{CredentialVersion: 2, Active: false}, true); !errors.Is(err, ErrStaleEvidence) {
		t.Fatalf("transition on unavailable account must be rejected, got %v", err)
	}
}
