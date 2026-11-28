// Package federation 实现外部 IdP 联邦认证（OIDC/SAML/CAS/LDAP）与 JIT 建号。
package federation

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/secret"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

var (
	ErrProviderNotFound = errors.New("federation: identity provider not found")
	ErrStateInvalid     = errors.New("federation: state invalid or expired")
	ErrIdentityNotFound = errors.New("federation: federated identity not found")
)

// ProviderStore 读取租户级身份源配置。
type ProviderStore interface {
	Get(ctx context.Context, tenantID, key string) (*domain.IdentityProvider, error)
	List(ctx context.Context, tenantID string) ([]domain.IdentityProvider, error)
}

type GormProviderStore struct{ store *db.Store }

func NewGormProviderStore(store *db.Store) *GormProviderStore {
	return &GormProviderStore{store: store}
}

func (s *GormProviderStore) Get(ctx context.Context, tenantID, key string) (*domain.IdentityProvider, error) {
	scoped, err := s.store.Scoped(domain.WithTenant(ctx, tenantID))
	if err != nil {
		return nil, err
	}
	var provider domain.IdentityProvider
	err = scoped.Where(&domain.IdentityProvider{Key: key, Status: "active"}).First(&provider).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrProviderNotFound
	}
	if err != nil {
		return nil, err
	}
	provider.Config, err = secret.Decrypt(provider.Config)
	if err != nil {
		return nil, err
	}
	return &provider, nil
}

func (s *GormProviderStore) List(ctx context.Context, tenantID string) ([]domain.IdentityProvider, error) {
	scoped, err := s.store.Scoped(domain.WithTenant(ctx, tenantID))
	if err != nil {
		return nil, err
	}
	var providers []domain.IdentityProvider
	err = scoped.Where("status = ?", "active").Find(&providers).Error
	if err != nil {
		return nil, err
	}
	for i := range providers {
		providers[i].Config, err = secret.Decrypt(providers[i].Config)
		if err != nil {
			return nil, err
		}
	}
	return providers, nil
}

// StateData 是 Begin 与 Callback 之间必须保留的服务端状态。
type StateData struct {
	ProviderKey  string    `json:"provider_key"`
	ReturnURL    string    `json:"return_url"`
	Nonce        string    `json:"nonce,omitempty"`
	CodeVerifier string    `json:"code_verifier,omitempty"`
	RequestID    string    `json:"request_id,omitempty"`
	Expires      time.Time `json:"expires"`
}

type StateStore interface {
	Save(ctx context.Context, tenantID, state string, data StateData, ttl time.Duration) error
	Take(ctx context.Context, tenantID, state string) (StateData, error)
}

type MemoryStateStore struct {
	mu   sync.Mutex
	data map[string]StateData
}

func NewMemoryStateStore() *MemoryStateStore {
	return &MemoryStateStore{data: map[string]StateData{}}
}

func stateKey(tenantID, state string) string { return tenantID + "\x00" + state }

func (s *MemoryStateStore) Save(ctx context.Context, tenantID, state string, data StateData, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data.Expires = time.Now().Add(ttl)
	s.data[stateKey(tenantID, state)] = data
	return nil
}

func (s *MemoryStateStore) Take(ctx context.Context, tenantID, state string) (StateData, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := stateKey(tenantID, state)
	data, ok := s.data[key]
	delete(s.data, key)
	if !ok || time.Now().After(data.Expires) {
		return StateData{}, ErrStateInvalid
	}
	return data, nil
}

// RedisStateStore 支持多实例，Take 用 GETDEL 保证 state 一次性。
type RedisStateStore struct{ rdb *redis.Client }

func NewRedisStateStore(rdb *redis.Client) *RedisStateStore { return &RedisStateStore{rdb: rdb} }

func redisStateKey(tenantID, state string) string {
	return fmt.Sprintf("iam:federation:%s:%s", tenantID, state)
}

func (s *RedisStateStore) Save(ctx context.Context, tenantID, state string, data StateData, ttl time.Duration) error {
	data.Expires = time.Now().Add(ttl)
	buf, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return s.rdb.Set(ctx, redisStateKey(tenantID, state), buf, ttl).Err()
}

func (s *RedisStateStore) Take(ctx context.Context, tenantID, state string) (StateData, error) {
	buf, err := s.rdb.GetDel(ctx, redisStateKey(tenantID, state)).Bytes()
	if err == redis.Nil {
		return StateData{}, ErrStateInvalid
	}
	if err != nil {
		return StateData{}, err
	}
	var data StateData
	if err := json.Unmarshal(buf, &data); err != nil {
		return StateData{}, err
	}
	if time.Now().After(data.Expires) {
		return StateData{}, ErrStateInvalid
	}
	return data, nil
}

// UserResolver 负责 JIT 建号与已有账号绑定。
type UserResolver interface {
	Resolve(ctx context.Context, tenantID, providerKey string, ident *domain.FederatedIdentity, cfg domain.IdPConfig) (*domain.User, error)
}

type GormUserResolver struct{ store *db.Store }

func NewGormUserResolver(store *db.Store) *GormUserResolver {
	return &GormUserResolver{store: store}
}

func (r *GormUserResolver) scoped(ctx context.Context, tenantID string) (*gorm.DB, error) {
	return r.store.Scoped(domain.WithTenant(ctx, tenantID))
}

func (r *GormUserResolver) Resolve(ctx context.Context, tenantID, providerKey string, ident *domain.FederatedIdentity, cfg domain.IdPConfig) (*domain.User, error) {
	if ident.Subject == "" {
		return nil, errors.New("federation: empty subject")
	}
	// 每次查询重新获取 scoped 句柄，避免复用已带 WHERE 条件的 GORM 句柄。
	links, err := r.scoped(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var link domain.Identity
	err = links.Where("provider = ? AND external_id = ?", providerKey, ident.Subject).First(&link).Error
	if err == nil {
		users, err := r.scoped(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		var user domain.User
		if err := users.Where("id = ? AND deleted_at IS NULL", link.UserID).First(&user).Error; err != nil {
			return nil, err
		}
		if user.Status != "active" {
			return nil, errors.New("federation: user is disabled")
		}
		return &user, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}

	// 按邮箱关联已有账号，避免重复建号。
	if cfg.LinkByEmail && ident.Email != "" {
		users, err := r.scoped(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		var user domain.User
		if err := users.Where("email = ? AND deleted_at IS NULL", strings.ToLower(ident.Email)).First(&user).Error; err == nil {
			if err := r.bindIdentity(ctx, tenantID, user.ID, providerKey, ident); err != nil {
				return nil, err
			}
			return &user, nil
		}
	}

	if !cfg.JITProvisioning {
		return nil, ErrIdentityNotFound
	}
	user, err := r.createUser(ctx, tenantID, ident)
	if err != nil {
		return nil, err
	}
	if err := r.bindIdentity(ctx, tenantID, user.ID, providerKey, ident); err != nil {
		return nil, err
	}
	return user, nil
}

func (r *GormUserResolver) createUser(ctx context.Context, tenantID string, ident *domain.FederatedIdentity) (*domain.User, error) {
	scoped, err := r.scoped(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		return nil, err
	}
	hash, err := bcrypt.GenerateFromPassword(password, 12)
	if err != nil {
		return nil, err
	}
	username := strings.ToLower(ident.Email)
	if idx := strings.IndexByte(username, '@'); idx > 0 {
		username = username[:idx]
	}
	if username == "" {
		username = strings.ToLower(ident.Subject)
	}
	username = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			return r
		}
		return -1
	}, username)
	if username == "" {
		username = "user"
	}
	username = fmt.Sprintf("%s-%s", username, base64.RawURLEncoding.EncodeToString(password[:4]))
	now := time.Now().UTC()
	u := &domain.User{
		ID:       "u_" + base64.RawURLEncoding.EncodeToString(password[:12]),
		TenantID: tenantID, Username: username, Email: strings.ToLower(ident.Email),
		Phone: ident.Phone, DisplayName: ident.DisplayName, PasswordHash: string(hash),
		Status: "active", MFAEnabled: false, CreatedAt: now, UpdatedAt: now,
	}
	if u.DisplayName == "" {
		u.DisplayName = username
	}
	if err := scoped.Create(u).Error; err != nil {
		return nil, err
	}
	return u, nil
}

func (r *GormUserResolver) bindIdentity(ctx context.Context, tenantID, userID, providerKey string, ident *domain.FederatedIdentity) error {
	scoped, err := r.scoped(ctx, tenantID)
	if err != nil {
		return err
	}
	metadata, err := json.Marshal(ident.Claims)
	if err != nil {
		return err
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	return scoped.Create(&domain.Identity{
		ID: base64.RawURLEncoding.EncodeToString(id), TenantID: tenantID,
		UserID: userID, Provider: providerKey, ExternalID: ident.Subject,
		Metadata: string(metadata), CreatedAt: time.Now().UTC(),
	}).Error
}

var (
	_ ProviderStore = (*GormProviderStore)(nil)
	_ StateStore    = (*MemoryStateStore)(nil)
	_ UserResolver  = (*GormUserResolver)(nil)
)
