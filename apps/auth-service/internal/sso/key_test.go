package sso

import (
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
)

// iam_sso Cookie 的值就是会话口令，明文入 key 会让 Redis 快照变成可冒用的会话集合。
func TestSessionKeysAreDigested(t *testing.T) {
	token := "plain-session-cookie-value"

	key := sessionKey("t1", onetime.Digest(token))
	if strings.Contains(key, token) {
		t.Fatalf("session key leaks plaintext: %s", key)
	}
	if key != "iam:sso:t1:"+onetime.Digest(token) {
		t.Fatalf("session key = %s", key)
	}

	clientsKey := sessionClientsKey("t1", token)
	if strings.Contains(clientsKey, token) {
		t.Fatalf("client index key leaks plaintext: %s", clientsKey)
	}
}

// 句柄映射键只含公开句柄：它必须能离开 Redis 快照而无害，因此不套摘要，
// 否则设备列表无法从索引值反查会话。
func TestHandleKeyCarriesOnlyPublicHandle(t *testing.T) {
	handle := "public-session-handle"
	key := handleKey("t1", handle)
	if !strings.Contains(key, handle) {
		t.Fatalf("handle key must be resolvable from handle: %s", key)
	}
	if strings.HasPrefix(key, "iam:sso:") {
		t.Fatalf("handle key must not share the session key namespace: %s", key)
	}
}
