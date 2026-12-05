package sso

import (
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
)

// iam_sso Cookie 的值就是 sessionID，明文入 key 会让 Redis 快照变成可冒用的会话集合。
func TestSessionKeysAreDigested(t *testing.T) {
	sessionID := "plain-session-cookie-value"

	key := ssoKey("t1", sessionID)
	if strings.Contains(key, sessionID) {
		t.Fatalf("session key leaks plaintext: %s", key)
	}
	if key != "iam:sso:t1:"+onetime.Digest(sessionID) {
		t.Fatalf("session key = %s", key)
	}

	clientsKey := sessionClientsKey("t1", sessionID)
	if strings.Contains(clientsKey, sessionID) {
		t.Fatalf("client index key leaks plaintext: %s", clientsKey)
	}
}
