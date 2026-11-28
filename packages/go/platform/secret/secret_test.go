package secret

import (
	"strings"
	"testing"
)

func TestRoundTripAndPassthrough(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", "test-key-for-aes-gcm")
	plaintext := `{"oidc":{"client_secret":"s3cr3t"}}`
	ciphertext, err := Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ciphertext, Prefix) || strings.Contains(ciphertext, "s3cr3t") {
		t.Fatalf("ciphertext leaked plaintext: %s", ciphertext)
	}
	decrypted, err := Decrypt(ciphertext)
	if err != nil || decrypted != plaintext {
		t.Fatalf("roundtrip failed: %s %v", decrypted, err)
	}
	plain, err := Decrypt(`{"legacy":true}`)
	if err != nil || plain != `{"legacy":true}` {
		t.Fatalf("legacy plaintext must pass through: %v", err)
	}
	again, err := Encrypt(ciphertext)
	if err != nil || again != ciphertext {
		t.Fatalf("already encrypted value must be idempotent: %v", err)
	}
}

func TestWrongKeyAndTamper(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", "key-one")
	ciphertext, err := Encrypt("secret-value")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDP_ENCRYPTION_KEY", "key-two")
	if _, err := Decrypt(ciphertext); err == nil {
		t.Fatal("wrong key must fail")
	}
	t.Setenv("IDP_ENCRYPTION_KEY", "key-one")
	tampered := ciphertext[:len(ciphertext)-2] + "xx"
	if _, err := Decrypt(tampered); err == nil {
		t.Fatal("tampered ciphertext must fail")
	}
}

func TestDisabledEncryption(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", "")
	value, err := Encrypt("plaintext")
	if err != nil || value != "plaintext" {
		t.Fatalf("disabled encryption: %s %v", value, err)
	}
}
