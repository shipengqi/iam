// Package secret 提供配置字段的对称加密（AES-256-GCM）。
// 密钥通过 IDP_ENCRYPTION_KEY 注入；未配置时保持明文以兼容本地开发。
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"strings"
)

const Prefix = "enc:v1:"

var ErrInvalidCiphertext = errors.New("secret: invalid ciphertext")

func key() ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv("IDP_ENCRYPTION_KEY"))
	if raw == "" {
		return nil, errors.New("secret: IDP_ENCRYPTION_KEY is not set")
	}
	if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	sum := sha256.Sum256([]byte(raw))
	return sum[:], nil
}

// Enabled 报告是否配置了加密密钥。
func Enabled() bool {
	return strings.TrimSpace(os.Getenv("IDP_ENCRYPTION_KEY")) != ""
}

// Encrypt 加密明文并返回带版本前缀的 base64url 字符串。已加密内容原样返回。
func Encrypt(plaintext string) (string, error) {
	if !Enabled() || strings.HasPrefix(plaintext, Prefix) {
		return plaintext, nil
	}
	k, err := key()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return Prefix + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Decrypt 解密带前缀的密文；旧明文原样返回，保证滚动升级兼容。
func Decrypt(value string) (string, error) {
	if !strings.HasPrefix(value, Prefix) {
		return value, nil
	}
	k, err := key()
	if err != nil {
		return "", err
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, Prefix))
	if err != nil {
		return "", ErrInvalidCiphertext
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", ErrInvalidCiphertext
	}
	plaintext, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", ErrInvalidCiphertext
	}
	return string(plaintext), nil
}
