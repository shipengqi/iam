package oidc_test

import (
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"strings"
	"testing"
)

func TestC1PKCERejectsMalformedVerifiers(t *testing.T) {
	for _, verifier := range []string{"short", strings.Repeat("a", 129), strings.Repeat("+", 43), strings.Repeat("汉", 43)} {
		if oidc.VerifyPKCE(verifier, oidc.CodeChallenge(verifier)) {
			t.Fatalf("accepted malformed verifier %q", verifier)
		}
	}
}
