// Package webauthn 实现 FIDO2/Passkey 注册与断言认证。
package webauthn

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
)

var (
	ErrSessionInvalid    = errors.New("webauthn: ceremony session invalid or expired")
	ErrUserDisabled      = errors.New("webauthn: user is not active")
	ErrCredentialExists  = errors.New("webauthn: credential already registered")
	ErrCredentialUnknown = errors.New("webauthn: unknown credential")
	ErrNotFound          = errors.New("webauthn: not found")
)

const DefaultSessionTTL = 5 * time.Minute

const (
	CeremonyRegistration = "registration"
	CeremonyLogin        = "login"
)

// CredentialStore 保存每个用户已注册的凭据。实现必须按 tenant_id 隔离。
type CredentialStore interface {
	List(ctx context.Context, tenantID, userID string) ([]webauthn.Credential, error)
	Save(ctx context.Context, tenantID, userID string, cred *webauthn.Credential) error
	Update(ctx context.Context, tenantID, userID string, cred *webauthn.Credential) error
	Delete(ctx context.Context, tenantID, userID string, credentialID []byte) error
	Exists(ctx context.Context, tenantID string, credentialID []byte) (bool, error)
}

// SessionStore 保存 Begin/Finish 之间的仪式数据，Finish 时必须一次性消费。
type SessionStore interface {
	Save(ctx context.Context, tenantID, ceremony, id string, data webauthn.SessionData, ttl time.Duration) error
	Take(ctx context.Context, tenantID, ceremony, id string) (webauthn.SessionData, error)
}

// UserStore 提供认证所需的最小用户视图。
type UserStore interface {
	GetByID(ctx context.Context, tenantID, userID string) (*domain.User, error)
	FindByIdentifier(ctx context.Context, tenantID, identifier string) (*domain.User, error)
	SetMFAEnabled(ctx context.Context, tenantID, userID string, enabled bool) error
}

// NewSessionID 生成不可预测的仪式 ID。
func NewSessionID() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// MemoryCredentialStore 仅供单元测试。
type MemoryCredentialStore struct {
	mu   sync.Mutex
	rows []memoryCredential
}

type memoryCredential struct {
	tenantID, userID string
	cred             webauthn.Credential
}

func (s *MemoryCredentialStore) List(ctx context.Context, tenantID, userID string) ([]webauthn.Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]webauthn.Credential, 0)
	for _, row := range s.rows {
		if row.tenantID == tenantID && row.userID == userID {
			out = append(out, row.cred)
		}
	}
	return out, nil
}

func (s *MemoryCredentialStore) Save(ctx context.Context, tenantID, userID string, cred *webauthn.Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows = append(s.rows, memoryCredential{tenantID, userID, *cred})
	return nil
}

func (s *MemoryCredentialStore) Update(ctx context.Context, tenantID, userID string, cred *webauthn.Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.rows {
		if s.rows[i].tenantID == tenantID && s.rows[i].userID == userID && string(s.rows[i].cred.ID) == string(cred.ID) {
			s.rows[i].cred = *cred
			return nil
		}
	}
	return ErrNotFound
}

func (s *MemoryCredentialStore) Delete(ctx context.Context, tenantID, userID string, credentialID []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows := s.rows[:0]
	for _, row := range s.rows {
		if row.tenantID == tenantID && row.userID == userID && string(row.cred.ID) == string(credentialID) {
			continue
		}
		rows = append(rows, row)
	}
	s.rows = rows
	return nil
}

func (s *MemoryCredentialStore) Exists(ctx context.Context, tenantID string, credentialID []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, row := range s.rows {
		if row.tenantID == tenantID && string(row.cred.ID) == string(credentialID) {
			return true, nil
		}
	}
	return false, nil
}

// MemorySessionStore 仅供单元测试，语义与 Redis GETDEL 一致（Take 后不可复用）。
type MemorySessionStore struct {
	mu   sync.Mutex
	data map[string]storedSession
}

type storedSession struct {
	data   webauthn.SessionData
	expiry time.Time
}

func NewMemorySessionStore() *MemorySessionStore {
	return &MemorySessionStore{data: map[string]storedSession{}}
}

func sessionKey(tenantID, ceremony, id string) string {
	return tenantID + "\x00" + ceremony + "\x00" + id
}

func (s *MemorySessionStore) Save(ctx context.Context, tenantID, ceremony, id string, data webauthn.SessionData, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[sessionKey(tenantID, ceremony, id)] = storedSession{data: data, expiry: time.Now().Add(ttl)}
	return nil
}

func (s *MemorySessionStore) Take(ctx context.Context, tenantID, ceremony, id string) (webauthn.SessionData, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := sessionKey(tenantID, ceremony, id)
	stored, ok := s.data[key]
	delete(s.data, key)
	if !ok || time.Now().After(stored.expiry) {
		return webauthn.SessionData{}, ErrSessionInvalid
	}
	return stored.data, nil
}

// CredentialJSON 将 webauthn.Credential 转为可持久化文本。
func CredentialJSON(cred *webauthn.Credential) (string, error) {
	buf, err := json.Marshal(cred)
	return string(buf), err
}
