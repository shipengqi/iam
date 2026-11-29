package service_test

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
)

func TestNewIDFormatAndTimeOrdering(t *testing.T) {
	first := service.NewID("abac")
	time.Sleep(2 * time.Millisecond)
	second := service.NewID("abac")

	for _, id := range []string{first, second} {
		parts := strings.SplitN(id, "_", 2)
		if len(parts) != 2 || parts[0] != "abac" {
			t.Fatalf("id must carry prefix: %q", id)
		}
		// 16 位时间戳 + 12 位随机后缀，保证字典序与时间序一致。
		if len(parts[1]) != 28 {
			t.Fatalf("id suffix must be 28 hex chars, got %q (%d)", id, len(parts[1]))
		}
		for _, r := range parts[1] {
			if !strings.ContainsRune("0123456789abcdef", r) {
				t.Fatalf("id suffix must be lowercase hex: %q", id)
			}
		}
	}
	if first >= second {
		t.Fatalf("ids must be lexicographically time-ordered: %q !< %q", first, second)
	}
}

func TestNewSecretTokenIsHighEntropyAndURLSafe(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 64; i++ {
		token := service.NewSecretToken(32)
		if len(token) != 43 {
			t.Fatalf("32-byte token must base64url-encode to 43 chars, got %d (%q)", len(token), token)
		}
		raw, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil || len(raw) != 32 {
			t.Fatalf("token must decode to 32 bytes: %v (%q)", err, token)
		}
		if strings.ContainsAny(token, "+/=") {
			t.Fatalf("token must be URL-safe without padding: %q", token)
		}
		if seen[token] {
			t.Fatalf("duplicate token generated: %q", token)
		}
		seen[token] = true
	}
}
