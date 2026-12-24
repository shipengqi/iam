package mfa

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

type memRecoveryCode struct {
	salt   string
	digest string
	used   bool
}

type memAuthenticator struct {
	secret       string
	lastUsedStep *int64
	codes        []memRecoveryCode
}

type memAccount struct {
	active            *memAuthenticator
	pending           *memAuthenticator
	credentialVersion int64
	mfaRequired       bool
	mfaEnabled        bool
}

// MemoryStore 是与 GormSecretStore 遵守同一契约的纯内存 Store 实现（供单测使用）。
// 它维护独立的 pending/active 认证器、单步防重放、规范化恢复码以及代际/mfa_required 状态。
type MemoryStore struct {
	mu       sync.Mutex
	accounts map[string]*memAccount
	now      func() time.Time
}

// NewMemoryStore 构造纯内存 TOTP Store。
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		accounts: make(map[string]*memAccount),
		now:      time.Now,
	}
}

func memKey(tenantID, userID string) string { return tenantID + ":" + userID }

func (s *MemoryStore) account(tenantID, userID string) *memAccount {
	k := memKey(tenantID, userID)
	acc, ok := s.accounts[k]
	if !ok {
		acc = &memAccount{credentialVersion: 1}
		s.accounts[k] = acc
	}
	return acc
}

func normalizeRecoveryBatch(codes []string) ([]memRecoveryCode, error) {
	seen := make(map[string]bool, len(codes))
	out := make([]memRecoveryCode, 0, len(codes))
	for _, code := range codes {
		normalized := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
		if raw, err := hex.DecodeString(normalized); err != nil || len(raw) < 16 || seen[normalized] {
			return nil, ErrInvalidCode
		}
		seen[normalized] = true
		salt, err := securityID("")
		if err != nil {
			return nil, err
		}
		out = append(out, memRecoveryCode{
			salt:   salt,
			digest: codeDigest(salt, code),
		})
	}
	return out, nil
}

func (s *MemoryStore) Save(_ context.Context, tenantID, userID, secret string, recoveryCodes []string) error {
	batch, err := normalizeRecoveryBatch(recoveryCodes)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.account(tenantID, userID)
	// 与 GormSecretStore 一致：保留现有 active 认证器与恢复批次，只替换 pending。
	acc.pending = &memAuthenticator{secret: secret, codes: batch}
	return nil
}

func (s *MemoryStore) Get(_ context.Context, tenantID, userID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.accounts[memKey(tenantID, userID)]
	if acc == nil || acc.active == nil {
		return "", nil
	}
	return acc.active.secret, nil
}

func (s *MemoryStore) VerifyTOTP(_ context.Context, tenantID, userID, code string, confirm bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.accounts[memKey(tenantID, userID)]
	if acc == nil {
		return false, ErrNotEnrolled
	}
	target := acc.active
	if confirm {
		target = acc.pending
	}
	if target == nil {
		return false, ErrNotEnrolled
	}
	step, valid := matchingStep(code, target.secret, s.now().UTC())
	if !valid || (target.lastUsedStep != nil && step <= *target.lastUsedStep) {
		return false, nil
	}
	used := step
	target.lastUsedStep = &used
	if confirm {
		acc.active = target
		acc.pending = nil
		acc.mfaRequired = true
		acc.mfaEnabled = true
		acc.credentialVersion++
	}
	return true, nil
}

func (s *MemoryStore) ConsumeRecoveryCode(_ context.Context, tenantID, userID, code string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.accounts[memKey(tenantID, userID)]
	if acc == nil || acc.active == nil {
		return false, nil
	}
	for i := range acc.active.codes {
		c := &acc.active.codes[i]
		if c.used {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(codeDigest(c.salt, code)), []byte(c.digest)) == 1 {
			c.used = true
			return true, nil
		}
	}
	return false, nil
}

func (s *MemoryStore) Delete(_ context.Context, tenantID, userID string, clearRequirement bool) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.account(tenantID, userID)
	if acc.active == nil && acc.pending == nil {
		return acc.credentialVersion, nil
	}
	acc.active = nil
	acc.pending = nil
	acc.mfaEnabled = false
	if clearRequirement {
		acc.mfaRequired = false
	}
	acc.credentialVersion++
	return acc.credentialVersion, nil
}

func (s *MemoryStore) Status(_ context.Context, tenantID, userID string) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.accounts[memKey(tenantID, userID)]
	if acc == nil {
		return Status{}, nil
	}
	out := Status{
		Enabled: acc.active != nil,
		Pending: acc.pending != nil,
	}
	if acc.active != nil {
		for _, c := range acc.active.codes {
			if !c.used {
				out.RecoveryCodesRemaining++
			}
		}
	}
	return out, nil
}

func (s *MemoryStore) ReplaceRecoveryCodes(_ context.Context, tenantID, userID string, recoveryCodes []string) error {
	batch, err := normalizeRecoveryBatch(recoveryCodes)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	acc := s.accounts[memKey(tenantID, userID)]
	if acc == nil || acc.active == nil {
		return ErrNotEnrolled
	}
	acc.active.codes = batch
	return nil
}

// CredentialVersion 返回内存中记录的凭据代际（供单测断言契约一致性）。
func (s *MemoryStore) CredentialVersion(tenantID, userID string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if acc := s.accounts[memKey(tenantID, userID)]; acc != nil {
		return acc.credentialVersion
	}
	return 1
}

// MFARequired 返回内存中记录的账号 MFA 要求（供单测断言契约一致性）。
func (s *MemoryStore) MFARequired(tenantID, userID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if acc := s.accounts[memKey(tenantID, userID)]; acc != nil {
		return acc.mfaRequired
	}
	return false
}

var _ Store = (*MemoryStore)(nil)
