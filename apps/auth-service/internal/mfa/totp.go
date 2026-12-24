// Package mfa 实现基于 TOTP 的多因素认证（pquerna/otp，RFC 6238）。
package mfa

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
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

// Status 是用户 TOTP 认证器的只读状态视图（不含任何密钥或恢复码明文）。
type Status struct {
	Enabled                bool `json:"totp_enabled"`
	Pending                bool `json:"totp_pending"`
	RecoveryCodesRemaining int  `json:"recovery_codes_remaining"`
}

// ManagementStore 扩展 LifecycleStore，提供自助状态查询与恢复码批次替换能力。
type ManagementStore interface {
	Status(ctx context.Context, tenantID, userID string) (Status, error)
	ReplaceRecoveryCodes(ctx context.Context, tenantID, userID string, recoveryCodes []string) error
}

// Manager 管理 MFA 注册、校验与解绑。
type Manager struct {
	issuer string
	store  LifecycleStore
}

// SecretStore 保存长期认证器和恢复批次。生产使用加密数据库，内存仅供测试。
type SecretStore interface {
	// Save 写入新的 pending 认证器；已有 active TOTP 与恢复码保持不变，
	// 直到 Confirm 成功后才在同一事务内撤销旧凭据并递增凭据代际。
	Save(ctx context.Context, tenantID, userID, secret string, recoveryCodes []string) error
	Get(ctx context.Context, tenantID, userID string) (secret string, err error)
	// ConsumeRecoveryCode 消费一个恢复码（一次性），返回是否成功。
	// 冲突耗尽/存储不可用由 error 表达，绝不返回 (false, nil) 伪装成「码不存在」。
	ConsumeRecoveryCode(ctx context.Context, tenantID, userID, code string) (bool, error)
	// Delete 原子撤销 TOTP 及其恢复批次，保留用户 MFA 要求和历史。
	Delete(ctx context.Context, tenantID, userID string) error
}

func NewManager(issuer string, store LifecycleStore) *Manager {
	if store == nil {
		panic("mfa: lifecycle store is required")
	}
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
	codes, err := generateRecoveryCodes(10)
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
	_, err := m.VerifyFactor(ctx, tenantID, userID, code)
	return err
}

// VerifyFactor 校验 TOTP 或一次性恢复码，并返回本次真实使用的认证方法。
//
// 区分方法不是装饰：恢复码只允许进入受限恢复事务，不能像 TOTP 那样直接完成
// 正常 MFA（ADR-0009）。把它折成一个 bool 会让调用方无法区分这两条路径。
func (m *Manager) VerifyFactor(ctx context.Context, tenantID, userID, code string) (string, error) {
	code = strings.TrimSpace(code)
	valid, err := m.store.VerifyTOTP(ctx, tenantID, userID, code, false)
	if err != nil {
		return "", err
	}
	if valid {
		return authn.MethodTOTP, nil
	}
	// 恢复码校验（一次性）；ConsumeRecoveryCode 的四态已区分「码不存在」与系统错误。
	ok, err := m.store.ConsumeRecoveryCode(ctx, tenantID, userID, code)
	if err != nil {
		return "", err
	}
	if ok {
		return authn.MethodRecoveryCode, nil
	}
	return "", ErrInvalidCode
}

// Disable revokes the authenticator and batch atomically; MFA requirements remain.
func (m *Manager) Disable(ctx context.Context, tenantID, userID string) error {
	if m.store == nil {
		return errors.New("mfa: secret store not configured")
	}
	return m.store.Delete(ctx, tenantID, userID)
}

// VerifyTOTPOnly 仅校验动态 TOTP 码（不接受恢复码），用于自助关闭 MFA 或重生成恢复码等高敏确认。
func (m *Manager) VerifyTOTPOnly(ctx context.Context, tenantID, userID, code string) error {
	valid, err := m.store.VerifyTOTP(ctx, tenantID, userID, strings.TrimSpace(code), false)
	if err != nil {
		return err
	}
	if !valid {
		return ErrInvalidCode
	}
	return nil
}

// Status 返回当前用户的 TOTP 启用状态与剩余恢复码数。
func (m *Manager) Status(ctx context.Context, tenantID, userID string) (Status, error) {
	if ms, ok := m.store.(ManagementStore); ok {
		return ms.Status(ctx, tenantID, userID)
	}
	secret, err := m.store.Get(ctx, tenantID, userID)
	if err != nil {
		return Status{}, err
	}
	return Status{Enabled: secret != ""}, nil
}

// RegenerateRecoveryCodes 为已启用 TOTP 的用户原子撤销旧恢复码批次并签发一组新的 10 个恢复码。
func (m *Manager) RegenerateRecoveryCodes(ctx context.Context, tenantID, userID string) ([]string, error) {
	ms, ok := m.store.(ManagementStore)
	if !ok {
		return nil, errors.New("mfa: recovery code regeneration not supported by store")
	}
	codes, err := generateRecoveryCodes(10)
	if err != nil {
		return nil, err
	}
	if err := ms.ReplaceRecoveryCodes(ctx, tenantID, userID, codes); err != nil {
		return nil, err
	}
	return codes, nil
}

func (m *Manager) Confirm(ctx context.Context, tenantID, userID, code string) error {
	ok, err := m.store.VerifyTOTP(ctx, tenantID, userID, code, true)
	if err != nil {
		return err
	}
	if !ok {
		return ErrInvalidCode
	}
	return nil
}

func generateRecoveryCodes(n int) ([]string, error) {
	codes := make([]string, 0, n)
	for i := 0; i < n; i++ {
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		// 分组只改变展示，不截断任何随机字节。
		h := strings.ToUpper(hex.EncodeToString(buf))
		codes = append(codes, h[:8]+"-"+h[8:16]+"-"+h[16:24]+"-"+h[24:])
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
