// Package mfa 实现基于 TOTP 的多因素认证（pquerna/otp，RFC 6238）。
package mfa

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"sync"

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

// SecretStore 抽象 MFA 密钥存储（生产用 DB，测试用内存）。
type SecretStore interface {
	Save(ctx context.Context, tenantID, userID, secret string, recoveryCodes []string) error
	Get(ctx context.Context, tenantID, userID string) (secret string, recoveryCodes []string, err error)
	// ConsumeRecoveryCode 消费一个恢复码（一次性），返回是否成功。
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
func (m *Manager) Verify(ctx context.Context, tenantID, userID, code string) error {
	secret, recoveryCodes, err := m.store.Get(ctx, tenantID, userID)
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
	// 恢复码校验（一次性）
	for _, rc := range recoveryCodes {
		if constantTimeEqual(rc, code) {
			ok, err := m.store.ConsumeRecoveryCode(ctx, tenantID, userID, code)
			if err != nil {
				return err
			}
			if ok {
				return nil
			}
		}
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

// MemorySecretStore 进程内实现，仅供测试。
type MemorySecretStore struct {
	mu       sync.RWMutex
	secrets  map[string]mfaEntry
}
type mfaEntry struct {
	secret string
	codes  []string
}

func NewMemorySecretStore() *MemorySecretStore {
	return &MemorySecretStore{secrets: map[string]mfaEntry{}}
}

func key(tenantID, userID string) string { return tenantID + ":" + userID }

func (s *MemorySecretStore) Save(ctx context.Context, tenantID, userID, secret string, codes []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secrets[key(tenantID, userID)] = mfaEntry{secret: secret, codes: codes}
	return nil
}

func (s *MemorySecretStore) Get(ctx context.Context, tenantID, userID string) (string, []string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e := s.secrets[key(tenantID, userID)]
	return e.secret, e.codes, nil
}

func (s *MemorySecretStore) ConsumeRecoveryCode(ctx context.Context, tenantID, userID, code string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(tenantID, userID)
	e, ok := s.secrets[k]
	if !ok {
		return false, nil
	}
	for i, c := range e.codes {
		if c == code {
			e.codes = append(e.codes[:i], e.codes[i+1:]...)
			s.secrets[k] = e
			return true, nil
		}
	}
	return false, nil
}

var _ SecretStore = (*MemorySecretStore)(nil)
