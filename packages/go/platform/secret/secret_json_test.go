package secret

import (
	"encoding/json"
	"strings"
	"testing"
)

// JSONB 列形态：密文以 JSON 字符串字面量写入，读出时 Decrypt 必须能直接还原。
func TestEncryptJSONRoundTrip(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", testKey('j'))
	plaintext := `{"oidc":{"client_secret":"s3cr3t"}}`

	stored, err := EncryptJSON(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid([]byte(stored)) {
		t.Fatalf("EncryptJSON must return valid JSON: %s", stored)
	}
	var inner string
	if err := json.Unmarshal([]byte(stored), &inner); err != nil || !strings.HasPrefix(inner, Prefix) {
		t.Fatalf("expected JSON string ciphertext, got %s (%v)", stored, err)
	}
	// 关键兼容点：auth-service 等旧调用点只调 Decrypt，仍要能处理 JSONB 读出形态。
	decrypted, err := Decrypt(stored)
	if err != nil || decrypted != plaintext {
		t.Fatalf("Decrypt of JSONB form: %s %v", decrypted, err)
	}
}

func TestEncryptJSONPassthroughWithoutKey(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	t.Setenv("IDP_ENCRYPTION_KEY", "")
	plaintext := `{"oidc":{"client_secret":"s3cr3t"}}`
	stored, err := EncryptJSON(plaintext)
	if err != nil || stored != plaintext {
		t.Fatalf("disabled encryption must keep plaintext JSON: %s %v", stored, err)
	}
}
