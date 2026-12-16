// Package secret 提供配置字段的对称加密（AES-256-GCM）。
// 密钥通过 IDP_ENCRYPTION_KEY 注入，必须是标准 base64 编码的 32 字节随机数；
// 每个进程在启动期调用 Configure 校验，非 dev/test 环境缺少密钥直接启动失败。
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

const Prefix = "enc:v1:"

// KeyEnvVar 是 AES-256-GCM 密钥的唯一环境变量名。
const KeyEnvVar = "IDP_ENCRYPTION_KEY"

// DevKeyBase64 是 32 个 'k' 的标准 base64 表示，仅供本地开发与测试固定使用。
// 它不是秘密；Configure 在非 dev/test 环境拒绝它，生产必须生成随机 32 字节。
const DevKeyBase64 = "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s="

var ErrInvalidCiphertext = errors.New("secret: invalid ciphertext")

// ErrEncryptionUnavailable 表示当前环境要求加密但未配置可用密钥。
var ErrEncryptionUnavailable = errors.New("secret: encryption key is not configured")

// Configure 校验进程级加密密钥，由每个服务的启动配置加载入口调用。
//
// appEnv 取 APP_ENV：dev/test 允许不配置密钥（明文落库，仅本地开发），
// 其余环境必须在启动期提供一个合法密钥，否则返回错误终止启动——不写明文。
// 无论哪个环境，已配置的密钥都必须严格是 32 字节标准 base64，占位值一律拒绝：
// 哈希任意字符串当密钥会让占位符看起来“可用”，正是这条路径要堵住的。
func Configure(appEnv string) error {
	return Validate(os.Getenv(KeyEnvVar), appEnv)
}

// Validate 是 Configure 的纯函数版本，便于测试与显式传参。
func Validate(raw, appEnv string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if IsLocalEnv(appEnv) {
			return nil
		}
		return fmt.Errorf("secret: %s must hold 32 random bytes in standard base64 (APP_ENV=%q); refusing to run without encryption", KeyEnvVar, appEnv)
	}
	if trimmed == DevKeyBase64 && !IsLocalEnv(appEnv) {
		return fmt.Errorf("secret: %s uses the local development key (APP_ENV=%q); generate 32 random bytes", KeyEnvVar, appEnv)
	}
	_, err := ParseKey(trimmed)
	return err
}

// IsLocalEnv 报告 appEnv 是否属于允许明文配置的本地环境。
func IsLocalEnv(appEnv string) bool {
	switch strings.ToLower(strings.TrimSpace(appEnv)) {
	case "dev", "development", "local", "test":
		return true
	default:
		return false
	}
}

// ParseKey 把密钥字符串解码成 AES 密钥，拒绝占位值和非 32 字节的输入。
func ParseKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("secret: %s is not set", KeyEnvVar)
	}
	if looksLikePlaceholder(trimmed) {
		return nil, fmt.Errorf("secret: %s still holds the deployment placeholder %q; generate 32 random bytes", KeyEnvVar, trimmed)
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil || len(decoded) != 32 {
		return nil, fmt.Errorf("secret: %s must be 32 bytes encoded in standard base64", KeyEnvVar)
	}
	return decoded, nil
}

func looksLikePlaceholder(raw string) bool {
	upper := strings.ToUpper(raw)
	return strings.Contains(upper, "REPLACE_WITH") || strings.Contains(upper, "CHANGE_ME")
}

func key() ([]byte, error) {
	return ParseKey(os.Getenv(KeyEnvVar))
}

// Enabled 报告是否配置了加密密钥。
func Enabled() bool {
	return strings.TrimSpace(os.Getenv(KeyEnvVar)) != ""
}

// Encrypt 加密明文并返回带版本前缀的 base64url 字符串。
// 明文即使以 enc:v1: 开头也会被当作普通明文加密，保证 Decrypt 可无损还原。
// 未配置密钥时只在 dev/test 环境保持明文；其余环境 fail closed 返回错误。
func Encrypt(plaintext string) (string, error) {
	if !Enabled() {
		if IsLocalEnv(os.Getenv("APP_ENV")) {
			return plaintext, nil
		}
		return "", ErrEncryptionUnavailable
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

// EncryptIfNeeded 对已带密文前缀的值保持幂等，其余值按 Encrypt 加密。
// 需要加密但未配置密钥时同样 fail closed，不返回未加密内容。
func EncryptIfNeeded(plaintext string) (string, error) {
	if strings.HasPrefix(plaintext, Prefix) {
		if !Enabled() {
			if IsLocalEnv(os.Getenv("APP_ENV")) {
				return plaintext, nil
			}
			return "", ErrEncryptionUnavailable
		}
		if _, err := key(); err != nil {
			return "", err
		}
		return plaintext, nil
	}
	return Encrypt(plaintext)
}

// EncryptJSON 是 Encrypt 的 JSONB 列版本：密文以 JSON 字符串字面量（"enc:v1:..."）
// 返回，保证整体是合法 JSON；未启用密钥时原样返回明文 JSON。
func EncryptJSON(plaintext string) (string, error) {
	ciphertext, err := Encrypt(plaintext)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(ciphertext, Prefix) {
		return ciphertext, nil
	}
	quoted, err := json.Marshal(ciphertext)
	if err != nil {
		return "", err
	}
	return string(quoted), nil
}

// Decrypt 解密带前缀的密文；未加密的明文原样返回，保证滚动升级兼容。
// 密文也可能以 JSON 字符串字面量出现（JSONB 列读出的形态），此时先取出字符串再解密。
func Decrypt(value string) (string, error) {
	if !strings.HasPrefix(value, Prefix) {
		if inner, ok := unquoteCiphertext(value); ok {
			return Decrypt(inner)
		}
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

// unquoteCiphertext 识别 "enc:v1:..." 这类 JSON 字符串字面量形式的密文。
func unquoteCiphertext(value string) (string, bool) {
	trimmed := strings.TrimSpace(value)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var inner string
	if err := json.Unmarshal([]byte(trimmed), &inner); err != nil {
		return "", false
	}
	if !strings.HasPrefix(inner, Prefix) {
		return "", false
	}
	return inner, true
}
