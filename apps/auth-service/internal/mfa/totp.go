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
	Secret        string   `json:"secret"`
	ProvisionURI  string   `json:"provision_uri"` // otpauth://  URI，供验证器 App 扫码
	RecoveryCodes []string `json:"recovery_codes"`
}

// Manager 管理 MFA 注册、校验与解绑。
type Manager struct {
	issuer string
	store  SecretStore
	flags  MFAFlagStore
}

// SecretStore 抽象 MFA 密钥存储（生产用 Redis，测试用内存）。
type SecretStore interface {
	Save(ctx context.Context, tenantID, userID, secret string, recoveryCodes []string) error
	Get(ctx context.Context, tenantID, userID string) (secret string, err error)
	// ConsumeRecoveryCode 消费一个恢复码（一次性），返回是否成功。
	// 冲突耗尽/存储不可用由 error 表达，绝不返回 (false, nil) 伪装成「码不存在」。
	ConsumeRecoveryCode(ctx context.Context, tenantID, userID, code string) (bool, error)
	// Delete 清除用户的 TOTP 密钥（解绑/重置）。恢复码 key 因代际失配不可达，
	// 由 TTL 自然清理，无需逐个删除。
	Delete(ctx context.Context, tenantID, userID string) error
}

// MFAFlagStore 是用户 mfa_enabled 标志的写入 port（生产由 webauthn.GormUserStore 满足）。
// 解绑必须同时「清 secret」与「关标志」，顺序由 Manager.Disable 统一编排。
type MFAFlagStore interface {
	SetMFAEnabled(ctx context.Context, tenantID, userID string, enabled bool) error
}

// Option 用于在不破坏既有两参构造的前提下注入可选依赖。
type Option func(*Manager)

// WithMFAFlagStore 注入 mfa_enabled 标志写入端；未注入时 Disable 拒绝执行，
// 避免出现「secret 已删但标志仍为 true」的半状态。
func WithMFAFlagStore(store MFAFlagStore) Option {
	return func(m *Manager) { m.flags = store }
}

func NewManager(issuer string, store SecretStore, opts ...Option) *Manager {
	m := &Manager{issuer: issuer, store: store}
	for _, opt := range opts {
		opt(m)
	}
	return m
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

// Disable 解绑 MFA：先关闭 mfa_enabled 标志，再删 TOTP 密钥。
//
// 顺序不可颠倒，必须选「安全退化方向」：失败时宁可留下可被重新 enrol 的旧 secret，
// 也不能留下「标志仍为 true 却已无 secret」的死锁（用户既验证不了也无法自助重绑）。
//   - 关标志失败 → 直接返回错误，secret 保留，用户仍可重新 enrol；
//   - 关标志成功、删 secret 失败 → 返回错误，但用户已不在 MFA 强制侧，可自助
//     重新 enrol；残留旧 secret 会在 Enroll 时被覆盖，不会锁死用户。
//
// 反过来「先删 secret 再关标志」会在标志写失败时把用户锁在 MFA 外。
func (m *Manager) Disable(ctx context.Context, tenantID, userID string) error {
	if m.store == nil {
		return errors.New("mfa: secret store not configured")
	}
	if m.flags == nil {
		// 没有标志写入端就无从保证「解绑」完整：宁可拒绝，也不动 secret。
		return errors.New("mfa: mfa flag store not configured")
	}
	if err := m.flags.SetMFAEnabled(ctx, tenantID, userID, false); err != nil {
		return err
	}
	return m.store.Delete(ctx, tenantID, userID)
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
