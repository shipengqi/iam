// Package federation 实现外部 IdP 联邦认证（OIDC/SAML/CAS/LDAP）与 JIT 建号。
package federation

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	fedbinding "github.com/iam-platform/iam/packages/go/platform/federation"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/secret"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

var (
	ErrProviderNotFound = errors.New("federation: identity provider not found")
	ErrStateInvalid     = errors.New("federation: state invalid or expired")
	// ErrReturnURLInvalid 表示 return_to 不是站内回跳地址：调用方参数错误，映射为 400。
	ErrReturnURLInvalid = errors.New("federation: return_to must be a same-origin path")
	ErrIdentityNotFound = fedbinding.ErrIdentityNotFound
	ErrLinkConflict     = fedbinding.ErrLinkConflict
	ErrLastLoginMethod  = fedbinding.ErrLastLoginMethod
	ErrReauthentication = fedbinding.ErrReauthenticationRequired
	ErrCredentialStale  = fedbinding.ErrCredentialStale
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
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), s.store)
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
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), s.store)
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
	// Purpose 区分普通联邦登录与自助绑定；两种 state 不可交叉消费。
	Purpose string `json:"purpose,omitempty"`
	// StateID 是一次 state 的随机标识，用于绑定证据指纹，不写入外部请求。
	StateID string `json:"state_id,omitempty"`
	// LinkPrincipal 只在 Purpose=link 时存在，来自已验证的本地会话。
	LinkPrincipal LinkPrincipal `json:"link_principal,omitempty"`
}

// LinkPrincipal 是发起自助绑定时已验证的本地主体快照。
// 浏览器不能提供这些字段；回调时仓储会复核用户仍有效且代际未变化。
type LinkPrincipal struct {
	UserID            string    `json:"user_id"`
	SessionID         string    `json:"session_id,omitempty"`
	CredentialVersion int64     `json:"credential_version"`
	AuthTime          time.Time `json:"auth_time"`
	Methods           []string  `json:"methods,omitempty"`
	UserVerified      bool      `json:"user_verified,omitempty"`
}

type StateStore interface {
	Save(ctx context.Context, tenantID, state string, data StateData, ttl time.Duration) error
	Take(ctx context.Context, tenantID, state string) (StateData, error)
}

// statePolicy 声明本 adapter 的领域策略：state 缺失是 ErrStateInvalid，
// 存储故障只能是 503。四态到语义的对应由 onetime 唯一决定。
var statePolicy = onetime.Policy{
	NotFound: ErrStateInvalid,
	Message:  "credential store temporarily unavailable",
}

// RedisStateStore 是持有 onetime.Credential 的薄壳：两个实现（内存/Redis）共用
// 同一套原子性、过期与冲突语义，不再各自判 Expires。
type RedisStateStore struct{ cred onetime.Credential }

// NewStateStore 是规范构造函数，可注入任意 Credential。
func NewStateStore(cred onetime.Credential) *RedisStateStore { return &RedisStateStore{cred: cred} }

// NewRedisStateStore 是生产便捷构造。
func NewRedisStateStore(rdb *redis.Client) *RedisStateStore {
	return NewStateStore(onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts))
}

func redisStateKey(tenantID, state string) string {
	return fmt.Sprintf("iam:federation:%s:%s", tenantID, onetime.Digest(state))
}

func (s *RedisStateStore) Save(ctx context.Context, tenantID, state string, data StateData, ttl time.Duration) error {
	if s == nil || s.cred == nil {
		return errors.New("federation: state store not configured")
	}
	if tenantID == "" || state == "" {
		return errors.New("federation: empty tenant/state")
	}
	if ttl <= 0 {
		ttl = DefaultStateTTL
	}
	return s.cred.Issue(ctx, redisStateKey(tenantID, state), data, ttl)
}

func (s *RedisStateStore) Take(ctx context.Context, tenantID, state string) (StateData, error) {
	if s == nil || s.cred == nil {
		return StateData{}, response.NewAPIError(response.CodeStateUnavailable, "state store not configured", nil)
	}
	var data StateData
	if err := s.cred.Take(ctx, redisStateKey(tenantID, state), &data).Resolve(statePolicy); err != nil {
		return StateData{}, err
	}
	return data, nil
}

// MemoryStateStore 是测试用进程内实现，与 Redis 实现共用同一 onetime 语义。
type MemoryStateStore = RedisStateStore

// NewMemoryStateStore 构造基于 MemoryBackend 的测试 store。
func NewMemoryStateStore() *MemoryStateStore {
	return NewStateStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
}

// UserResolver 保留旧 seam 供既有装配与单测使用；生产服务优先使用 SourceResolver，
// 后者携带适配器类型，能计算稳定的来源命名空间。
type UserResolver interface {
	Resolve(ctx context.Context, tenantID, providerKey string, ident *domain.FederatedIdentity, cfg domain.IdPConfig) (*domain.User, error)
}

// SourceResolver 是 C4 的生产接口：显式来源、双向确认绑定、受控预置与解绑。
type SourceResolver interface {
	ResolveSource(ctx context.Context, tenantID, providerKey, providerType string, ident *domain.FederatedIdentity, cfg domain.IdPConfig, state StateData) (*domain.User, error)
	BindSource(ctx context.Context, tenantID, userID, providerKey, providerType string, ident *domain.FederatedIdentity, cfg domain.IdPConfig, state StateData, principal LinkPrincipal) error
	UnbindSource(ctx context.Context, tenantID, userID, providerKey, namespace string, principal LinkPrincipal) error
	PrebindSource(ctx context.Context, tenantID, actorID, userID, providerKey, providerType string, ident *domain.FederatedIdentity, cfg domain.IdPConfig) error
}

// SLOSubjectResolver 把 SAML LogoutRequest 中已验证的 NameID 映射到本地账号。
// 只读且不触发 JIT：登出永远不能创建账号；没有绑定或账号已不可用时返回
// ErrIdentityNotFound / ErrAccountNotActive，由调用方按幂等无目标处理。
type SLOSubjectResolver interface {
	LookupSubject(ctx context.Context, tenantID, providerKey, providerType, subject string, cfg domain.IdPConfig) (*domain.User, error)
}

type GormUserResolver struct {
	store    *db.Store
	bindings *fedbinding.BindingStore
}

func NewGormUserResolver(store *db.Store) *GormUserResolver {
	return &GormUserResolver{store: store, bindings: fedbinding.NewBindingStore(store)}
}

func sourceFrom(providerKey, providerType string, ident *domain.FederatedIdentity, cfg domain.IdPConfig) (fedbinding.Source, error) {
	namespace, err := fedbinding.Namespace(providerType, cfg)
	if err != nil {
		return fedbinding.Source{}, err
	}
	if ident == nil || ident.Subject == "" {
		return fedbinding.Source{}, fedbinding.ErrSubjectInvalid
	}
	emailVerified, phoneVerified := fedbinding.VerifiedClaims(ident)
	return fedbinding.Source{
		Namespace: namespace, ProviderKey: providerKey, ProviderType: providerType,
		Subject: ident.Subject, VerifiedEmail: emailVerified, VerifiedPhone: phoneVerified,
	}, nil
}

func evidenceFrom(state StateData, principal LinkPrincipal) fedbinding.Evidence {
	return fedbinding.Evidence{
		CredentialVersion: principal.CredentialVersion,
		AuthTime:          principal.AuthTime,
		Methods:           principal.Methods,
		StateFingerprint:  fedbinding.Fingerprint(state.StateID),
		NonceFingerprint:  fedbinding.Fingerprint(state.Nonce),
		RequireRecentAuth: true,
	}
}

// Resolve 使用配置推断的适配器类型；调用方若知道 provider.Type 应走 ResolveSource。
func (r *GormUserResolver) Resolve(ctx context.Context, tenantID, providerKey string, ident *domain.FederatedIdentity, cfg domain.IdPConfig) (*domain.User, error) {
	return r.ResolveSource(ctx, tenantID, providerKey, fedbinding.ProviderType(cfg), ident, cfg, StateData{})
}

func (r *GormUserResolver) ResolveSource(ctx context.Context, tenantID, providerKey, providerType string, ident *domain.FederatedIdentity, cfg domain.IdPConfig, _ StateData) (*domain.User, error) {
	src, err := sourceFrom(providerKey, providerType, ident, cfg)
	if err != nil {
		return nil, err
	}
	return r.bindings.Resolve(ctx, tenantID, src, cfg, ident)
}

func (r *GormUserResolver) BindSource(ctx context.Context, tenantID, userID, providerKey, providerType string, ident *domain.FederatedIdentity, cfg domain.IdPConfig, state StateData, principal LinkPrincipal) error {
	src, err := sourceFrom(providerKey, providerType, ident, cfg)
	if err != nil {
		return err
	}
	return r.bindings.Bind(ctx, tenantID, userID, src, ident, evidenceFrom(state, principal))
}

func (r *GormUserResolver) UnbindSource(ctx context.Context, tenantID, userID, providerKey, namespace string, principal LinkPrincipal) error {
	return r.bindings.Unbind(ctx, tenantID, userID, providerKey, namespace, evidenceFrom(StateData{}, principal))
}

func (r *GormUserResolver) PrebindSource(ctx context.Context, tenantID, actorID, userID, providerKey, providerType string, ident *domain.FederatedIdentity, cfg domain.IdPConfig) error {
	src, err := sourceFrom(providerKey, providerType, ident, cfg)
	if err != nil {
		return err
	}
	return r.bindings.Prebind(ctx, tenantID, actorID, userID, src, ident)
}

// LookupSubject 按 IdP 已验证 subject 读取活动绑定对应的本地账号，不执行 JIT。
func (r *GormUserResolver) LookupSubject(ctx context.Context, tenantID, providerKey, providerType, subject string, cfg domain.IdPConfig) (*domain.User, error) {
	ident := &domain.FederatedIdentity{Subject: subject}
	src, err := sourceFrom(providerKey, providerType, ident, cfg)
	if err != nil {
		return nil, err
	}
	return r.bindings.LookupUser(ctx, tenantID, src)
}

var (
	_ ProviderStore      = (*GormProviderStore)(nil)
	_ StateStore         = (*MemoryStateStore)(nil)
	_ UserResolver       = (*GormUserResolver)(nil)
	_ SourceResolver     = (*GormUserResolver)(nil)
	_ SLOSubjectResolver = (*GormUserResolver)(nil)
)
