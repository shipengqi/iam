// Package mfa 实现基于 TOTP 的多因素认证（pquerna/otp，RFC 6238）。
package mfa

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

var (
	ErrNotEnrolled = errors.New("mfa: user not enrolled")
	ErrInvalidCode = errors.New("mfa: invalid code")
)

// Enrollment 是 TOTP 注册结果。
type Enrollment struct {
	Secret      string   `json:"secret"`
	ProvisionURI string  `json:"provision_uri"` // otpauth://  URI，供验证器 App 扫码
	RecoveryCodes []string `json:"recovery_codes"`
}

// Manager 管理 MFA 注册与校验。
type Manager struct {
	issuer string
	store  SecretStore
}

// SecretStore 抽象 MFA 密钥存储（生产用 Redis，测试用内存）。
type SecretStore interface {
	Save(ctx context.Context, tenantID, userID, secret string, recoveryCodes []string) error
	Get(ctx context.Context, tenantID, userID string) (secret string, err error)
	// ConsumeRecoveryCode 消费一个恢复码（一次性），返回是否成功。
	// 冲突耗尽/存储不可用由 error 表达，绝不返回 (false, nil) 伪装成「码不存在」。
	ConsumeRecoveryCode(ctx context.Context, tenantID, userID, code string) (bool, error)
}

func NewManager(issuer string, store SecretStore) *Manager {
	return &Manager{issuer: issuer, store: store}
}

// Enroll 为用户生成 TOTP 密钥与恢复码。
func (m *Manager) Enroll(ctx context.Context, tenantID, userID, accountName string) (*Enrollment, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      m.issuer,
		AccountName: accountName,
		Period:      30,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return nil, err
	}
	codes, err := generateRecoveryCodes(8)
	if err != nil {
		return nil, err
	}
	if err := m.store.Save(ctx, tenantID, userID, key.Secret(), codes); err != nil {
		return nil, err
	}
	return &Enrollment{
		Secret: key.Secret(), ProvisionURI: key.URL(),
		RecoveryCodes: codes,
	}, nil
}

// Verify 校验 TOTP 码或恢复码。
// 恢复码直接交给 store 原子消费：不再「拉全部码再本地比对」，消除 TOCTOU。
func (m *Manager) Verify(ctx context.Context, tenantID, userID, code string) error {
	secret, err := m.store.Get(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	if secret == "" {
		return ErrNotEnrolled
	}
	code = strings.TrimSpace(code)
	// TOTP 校验（允许前后各 1 个时间窗口，共 ±30s）
	if totp.Validate(code, secret) {
		return nil
	}
	// 恢复码校验（一次性）；ConsumeRecoveryCode 的四态已区分「码不存在」与系统错误。
	ok, err := m.store.ConsumeRecoveryCode(ctx, tenantID, userID, code)
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	return ErrInvalidCode
}

func generateRecoveryCodes(n int) ([]string, error) {
	codes := make([]string, 0, n)
	for i := 0; i < n; i++ {
		buf := make([]byte, 8)
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		// 格式化为 XXXX-XXXX，便于用户输入
		h := strings.ToUpper(hex.EncodeToString(buf))
		codes = append(codes, h[:4]+"-"+h[4:8])
	}
	return codes, nil
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// MemorySecretStore 的构造与实现见 redis_secret_store.go：
// 它现在是基于 onetime.MemoryBackend 的同一套每码一 key 实现。
