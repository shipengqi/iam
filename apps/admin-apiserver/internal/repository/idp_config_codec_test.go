package repository

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/secret"
)

// 22P02 回归：加密后的配置必须以 JSON 字符串字面量落库，否则 jsonb 列直接拒绝写入。
func TestEncodeIdPConfigStoresValidJSONCiphertext(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", secret.DevKeyBase64)
	plain := `{"oidc":{"issuer":"https://idp.example.com","client_secret":"topsecret"}}`

	stored, err := encodeIdPConfig(plain)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !json.Valid([]byte(stored)) {
		t.Fatalf("stored config must be valid JSON for jsonb, got %q", stored)
	}
	if strings.Contains(stored, "topsecret") {
		t.Fatalf("stored config leaked plaintext: %q", stored)
	}
	var ciphertext string
	if err := json.Unmarshal([]byte(stored), &ciphertext); err != nil || !strings.HasPrefix(ciphertext, secret.Prefix) {
		t.Fatalf("stored config must be a JSON string ciphertext, got %q (%v)", stored, err)
	}

	back, err := decodeIdPConfig(stored)
	if err != nil || back != plain {
		t.Fatalf("decode: %q %v", back, err)
	}
}

func TestEncodeIdPConfigKeepsPlainJSONWithoutKey(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	t.Setenv("IDP_ENCRYPTION_KEY", "")
	plain := `{"oidc":{"client_id":"cid","client_secret":"topsecret"}}`

	stored, err := encodeIdPConfig(plain)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if stored != plain || !json.Valid([]byte(stored)) {
		t.Fatalf("disabled encryption must store plaintext JSON, got %q", stored)
	}
	back, err := decodeIdPConfig(stored)
	if err != nil || back != plain {
		t.Fatalf("decode: %q %v", back, err)
	}
}

func TestEncodeIdPConfigRejectsNonJSON(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	t.Setenv("IDP_ENCRYPTION_KEY", "")
	if _, err := encodeIdPConfig("not-json"); err == nil {
		t.Fatal("non-JSON config must be rejected before hitting jsonb")
	}
}

// 存量明文（未加密的历史行）仍需可读。
func TestDecodeIdPConfigReadsPlaintextObject(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", secret.DevKeyBase64)
	plain := `{"oidc":{"client_id":"cid"}}`
	got, err := decodeIdPConfig(plain)
	if err != nil || got != plain {
		t.Fatalf("legacy plaintext must pass through: %q %v", got, err)
	}
}
