package oidc

import (
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
)

// 一次性凭据明文不得出现在 Redis key 中：快照泄露不能等价于凭据泄露。
func TestCredentialKeysAreDigested(t *testing.T) {
	secret := "plain-refresh-token-do-not-leak"

	refreshKey := refreshTokenKey(secret)
	if strings.Contains(refreshKey, secret) {
		t.Fatalf("refresh key leaks plaintext: %s", refreshKey)
	}
	if refreshKey != "iam:oidc:refresh:"+onetime.Digest(secret) {
		t.Fatalf("refresh key = %s", refreshKey)
	}

	authCodeKey := codeKey(secret)
	if strings.Contains(authCodeKey, secret) {
		t.Fatalf("auth code key leaks plaintext: %s", authCodeKey)
	}
	if authCodeKey != "iam:oidc:code:"+onetime.Digest(secret) {
		t.Fatalf("auth code key = %s", authCodeKey)
	}
}
