package secret

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// testKey 是标准 base64 编码的 32 字节，与生产密钥形状一致。
func testKey(fill byte) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string(fill), 32)))
}

func TestRoundTripAndPassthrough(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", testKey('a'))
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
	again, err := EncryptIfNeeded(ciphertext)
	if err != nil || again != ciphertext {
		t.Fatalf("already encrypted value must be idempotent: %v", err)
	}
}

func TestEncryptEncryptsPlaintextStartingWithPrefix(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", testKey('a'))
	plaintext := Prefix + "looks-like-ciphertext-but-is-plaintext"
	ciphertext, err := Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if ciphertext == plaintext {
		t.Fatal("Encrypt treated plaintext with ciphertext prefix as already encrypted")
	}
	if !strings.HasPrefix(ciphertext, Prefix) {
		t.Fatalf("ciphertext missing prefix: %q", ciphertext)
	}
	decrypted, err := Decrypt(ciphertext)
	if err != nil || decrypted != plaintext {
		t.Fatalf("roundtrip with prefixed plaintext failed: %q %v", decrypted, err)
	}
}

func TestEncryptFailsClosedWithoutKeyOutsideLocalEnv(t *testing.T) {
	for _, appEnv := range []string{"prod", "staging", ""} {
		t.Run("APP_ENV="+appEnv, func(t *testing.T) {
			t.Setenv("APP_ENV", appEnv)
			t.Setenv("IDP_ENCRYPTION_KEY", "")
			if _, err := Encrypt("plaintext"); !errors.Is(err, ErrEncryptionUnavailable) {
				t.Fatalf("Encrypt error = %v, want ErrEncryptionUnavailable", err)
			}
			if _, err := EncryptIfNeeded("plaintext"); !errors.Is(err, ErrEncryptionUnavailable) {
				t.Fatalf("EncryptIfNeeded error = %v, want ErrEncryptionUnavailable", err)
			}
			if _, err := EncryptIfNeeded(Prefix + "ciphertext"); !errors.Is(err, ErrEncryptionUnavailable) {
				t.Fatalf("EncryptIfNeeded(prefixed) error = %v, want ErrEncryptionUnavailable", err)
			}
			if _, err := EncryptJSON(`{"secret":"x"}`); !errors.Is(err, ErrEncryptionUnavailable) {
				t.Fatalf("EncryptJSON error = %v, want ErrEncryptionUnavailable", err)
			}
		})
	}
}

func TestWrongKeyAndTamper(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", testKey('a'))
	ciphertext, err := Encrypt("secret-value")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDP_ENCRYPTION_KEY", testKey('b'))
	if _, err := Decrypt(ciphertext); err == nil {
		t.Fatal("wrong key must fail")
	}
	t.Setenv("IDP_ENCRYPTION_KEY", testKey('a'))
	tampered := ciphertext[:len(ciphertext)-2] + "xx"
	if _, err := Decrypt(tampered); err == nil {
		t.Fatal("tampered ciphertext must fail")
	}
}

// 任意字符串不再被 SHA-256 当作合法密钥：哈希兜底会让占位符“看起来可用”。
func TestParseKeyRejectsNonKeyMaterial(t *testing.T) {
	for _, raw := range []string{
		"",
		"test-key-for-aes-gcm",
		"REPLACE_WITH_BASE64_32_BYTES",
		"CHANGE_ME_REPLACE_WITH_32_BYTE_SECRET",
		base64.StdEncoding.EncodeToString([]byte("only-thirty-one-bytes-here-ab")),
	} {
		if _, err := ParseKey(raw); err == nil {
			t.Fatalf("ParseKey accepted %q", raw)
		}
	}
	if _, err := ParseKey(testKey('k')); err != nil {
		t.Fatalf("valid 32-byte base64 key rejected: %v", err)
	}
}

func TestConfigureGatesPlaintextByAppEnv(t *testing.T) {
	valid := testKey('c')
	cases := []struct {
		name    string
		key     string
		appEnv  string
		wantErr bool
	}{
		{name: "prod without key fails", key: "", appEnv: "prod", wantErr: true},
		{name: "unset app env fails", key: "", appEnv: "", wantErr: true},
		{name: "dev without key allowed", key: "", appEnv: "dev"},
		{name: "test without key allowed", key: "", appEnv: "test"},
		{name: "dev with valid key", key: valid, appEnv: "dev"},
		{name: "prod with valid key", key: valid, appEnv: "prod"},
		{name: "prod with placeholder fails", key: "REPLACE_WITH_BASE64_32_BYTES", appEnv: "prod", wantErr: true},
		// 占位符在 dev 也拒绝：它明确表示“尚未替换”，不该悄悄当密钥用。
		{name: "dev with placeholder fails", key: "REPLACE_WITH_BASE64_32_BYTES", appEnv: "dev", wantErr: true},
		{name: "prod with short key fails", key: "q2V5", appEnv: "prod", wantErr: true},
		{name: "dev with fixture key allowed", key: DevKeyBase64, appEnv: "dev"},
		{name: "prod with fixture key fails", key: DevKeyBase64, appEnv: "prod", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("IDP_ENCRYPTION_KEY", tc.key)
			err := Configure(tc.appEnv)
			if tc.wantErr && err == nil {
				t.Fatal("expected configuration error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

// dev 明文路径：本地环境密钥为空时保持原样，且不产生密文。
func TestDisabledEncryption(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	t.Setenv("IDP_ENCRYPTION_KEY", "")
	value, err := Encrypt("plaintext")
	if err != nil || value != "plaintext" {
		t.Fatalf("disabled encryption: %s %v", value, err)
	}
	value, err = EncryptIfNeeded("plaintext")
	if err != nil || value != "plaintext" {
		t.Fatalf("disabled EncryptIfNeeded: %s %v", value, err)
	}
}
