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
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/domain"
)

var (
	ErrSessionInvalid    = errors.New("webauthn: ceremony session invalid or expired")
	ErrUserDisabled      = errors.New("webauthn: user is not active")
	ErrCredentialExists  = errors.New("webauthn: credential already registered")
	ErrCredentialUnknown = errors.New("webauthn: unknown credential")
	ErrNotFound          = errors.New("webauthn: not found")
	// ErrCloneWarning 表示断言里的签名计数器没有前进：同一凭据私钥可能已存在
	// 两份并在并行使用。签名本身是合法的，所以协议层不会报错；拒绝是 RP 的决定。
	ErrCloneWarning = errors.New("webauthn: authenticator reported a possible cloned credential")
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

// MemorySessionStore 是测试用进程内实现，与 Redis 实现共用 onetime 语义。
type MemorySessionStore = RedisSessionStore

// NewMemorySessionStore 构造基于 MemoryBackend 的测试 store。
func NewMemorySessionStore() *MemorySessionStore {
	return NewSessionStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
}

// CredentialJSON 将 webauthn.Credential 转为可持久化文本。
func CredentialJSON(cred *webauthn.Credential) (string, error) {
	buf, err := json.Marshal(cred)
	return string(buf), err
}
