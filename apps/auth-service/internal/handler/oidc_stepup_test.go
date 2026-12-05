package handler

import (
	"net/url"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
)

func TestParseStepUp(t *testing.T) {
	q := url.Values{
		"prompt":     {"none login"},
		"max_age":    {"60"},
		"acr_values": {acrMFA},
		"login_hint": {" user@example.com "},
	}
	req, err := ParseStepUp(q)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !req.PromptLogin || req.MaxAge == nil || *req.MaxAge != 60 || !req.RequireMFA {
		t.Fatalf("unexpected step-up: %+v", req)
	}
	if req.LoginHint != "user@example.com" {
		t.Fatalf("login hint = %q", req.LoginHint)
	}

	for _, bad := range []url.Values{
		{"prompt": {"consent"}},
		{"max_age": {"-1"}},
		{"max_age": {"abc"}},
		{"acr_values": {"urn:unknown"}},
	} {
		if _, err := ParseStepUp(bad); err == nil {
			t.Fatalf("expected rejection for %v", bad)
		}
	}
}

func TestStepUpSatisfied(t *testing.T) {
	now := time.Now().UTC()
	fresh := authn.Context{AuthTime: now, Methods: []string{authn.MethodPassword, authn.MethodTOTP}}
	stale := authn.Context{AuthTime: now.Add(-10 * time.Minute), Methods: []string{authn.MethodPassword}}

	cases := []struct {
		name  string
		req   StepUpRequest
		ctx   authn.Context
		fresh bool
		want  bool
	}{
		{"no requirements", StepUpRequest{}, stale, false, true},
		{"prompt login rejects SSO session", StepUpRequest{PromptLogin: true}, fresh, false, false},
		{"prompt login accepts fresh txn", StepUpRequest{PromptLogin: true}, fresh, true, true},
		{"max age fresh", StepUpRequest{MaxAge: int64Ptr(300)}, fresh, false, true},
		{"max age stale", StepUpRequest{MaxAge: int64Ptr(300)}, stale, false, false},
		{"acr mfa satisfied", StepUpRequest{RequireMFA: true}, fresh, false, true},
		{"acr mfa missing", StepUpRequest{RequireMFA: true}, stale, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.req.Satisfied(tc.ctx, tc.fresh, now); got != tc.want {
				t.Fatalf("satisfied = %v, want %v", got, tc.want)
			}
		})
	}
}

func int64Ptr(v int64) *int64 { return &v }
