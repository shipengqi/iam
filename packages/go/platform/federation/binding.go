// Package federation 实现跨服务共用的外部身份绑定事实（ADR-0010）。
//
// 邮箱相同不是身份所有权证明：绑定键是「租户 + 来源命名空间 + 稳定 subject」。
// auth-service 用它解析联邦登录与自助双向确认，admin-apiserver 用它做受控预置。
// 本包不读 HTTP、不签发会话，只保证数据写入与生命周期判定一致。
package federation

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/domain/recentauth"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	IdentityActive  = "active"
	IdentityRevoked = "revoked"

	MethodSelfService  = "self_service_mutual"
	MethodAdminPrebind = "admin_prebind"
	MethodJIT          = "jit_provision"

	// MaxAuthAge 是自助绑定所要求的「近期真实认证」窗口（项目选定值）。
	MaxAuthAge = recentauth.FederatedBindingWindow
)

var (
	ErrIdentityNotFound         = errors.New("federation: federated identity not found")
	ErrSourceInvalid            = errors.New("federation: identity source namespace is missing or unstable")
	ErrSubjectInvalid           = errors.New("federation: external subject is missing")
	ErrLinkConflict             = errors.New("federation: subject is already bound to another identity")
	ErrAccountNotActive         = errors.New("federation: account is not active")
	ErrReauthenticationRequired = errors.New("federation: recent authentication is required")
	ErrCredentialStale          = errors.New("federation: credential generation changed")
	ErrLastLoginMethod          = errors.New("federation: cannot remove the last login method")
	ErrMappingDenied            = errors.New("federation: authoritative mapping actor is missing")
	ErrEmailInUse               = errors.New("federation: email belongs to another account")
)

// Source 是一次外部身份认证的来源事实。Namespace 由配置推导，不能由回调参数填写：
// 发行者/目录标识改变即产生新的命名空间，旧 subject 不应继承原绑定。
type Source struct {
	Namespace     string
	ProviderKey   string
	ProviderType  string
	Subject       string
	VerifiedEmail bool
	VerifiedPhone bool
}

func (s Source) Validate() error {
	if strings.TrimSpace(s.Namespace) == "" {
		return ErrSourceInvalid
	}
	if strings.TrimSpace(s.ProviderKey) == "" || strings.TrimSpace(s.Subject) == "" {
		return ErrSubjectInvalid
	}
	return nil
}

// Evidence 是建立绑定时必须一起持久化的一次性证据。
type Evidence struct {
	CredentialVersion int64
	AuthTime          time.Time
	Methods           []string
	StateFingerprint  string
	NonceFingerprint  string
	ActorID           string
	Method            string
	RequireRecentAuth bool
}

// RequireRecentAuth 是「近期真实认证」的唯一判定：凭据代际、已验证因子、
// 认证时间窗口与时钟偏移都在这一处。RequireRecentAuth 为假表示本次绑定不要求
// 该保证（例如管理性映射），为真时任何缺失或异常都 fail closed。
func RequireRecentAuth(ev Evidence) error {
	if !ev.RequireRecentAuth {
		return nil
	}
	if err := recentauth.RequireRecent(recentauth.Evidence{
		CredentialVersion: ev.CredentialVersion, Methods: ev.Methods, AuthTime: ev.AuthTime,
	}, time.Now(), recentauth.FederatedBindingWindow); err != nil {
		return ErrReauthenticationRequired
	}
	return nil
}

// Metadata 与 identities.metadata（JSON/JSONB）一一对应。旧数据只有 claims，
// 读取时缺失字段一律按「来源未确认」处理，不把它升级成可信绑定。
type Metadata struct {
	SourceNamespace   string            `json:"source_namespace,omitempty"`
	VerifiedEmail     bool              `json:"verified_email,omitempty"`
	VerifiedPhone     bool              `json:"verified_phone,omitempty"`
	BindingMethod     string            `json:"binding_method,omitempty"`
	CredentialVersion int64             `json:"credential_version,omitempty"`
	StateFingerprint  string            `json:"state_fingerprint,omitempty"`
	NonceFingerprint  string            `json:"nonce_fingerprint,omitempty"`
	ActorID           string            `json:"actor_id,omitempty"`
	ConfirmedAt       time.Time         `json:"confirmed_at,omitempty"`
	Claims            map[string]string `json:"claims,omitempty"`
}

// Namespace 返回不可变的身份源命名空间。只包含源的稳定标识，不含密钥或用户属性。
func Namespace(providerType string, cfg domain.IdPConfig) (string, error) {
	switch providerType {
	case "oidc":
		if cfg.OIDC == nil || strings.TrimSpace(cfg.OIDC.Issuer) == "" {
			return "", ErrSourceInvalid
		}
		return "oidc:" + strings.TrimRight(strings.TrimSpace(cfg.OIDC.Issuer), "/"), nil
	case "saml":
		if cfg.SAML == nil {
			return "", ErrSourceInvalid
		}
		entityID, err := resolveSAMLEntityID(cfg.SAML)
		if err != nil {
			return "", err
		}
		return "saml:" + entityID, nil
	case "ldap":
		if cfg.LDAP == nil || strings.TrimSpace(cfg.LDAP.URL) == "" || strings.TrimSpace(cfg.LDAP.BaseDN) == "" {
			return "", ErrSourceInvalid
		}
		return "ldap:" + strings.TrimSpace(cfg.LDAP.URL) + "|" + strings.TrimSpace(cfg.LDAP.BaseDN), nil
	case "cas":
		if cfg.CAS == nil || strings.TrimSpace(cfg.CAS.BaseURL) == "" {
			return "", ErrSourceInvalid
		}
		return "cas:" + strings.TrimRight(strings.TrimSpace(cfg.CAS.BaseURL), "/"), nil
	case "github":
		api := "https://api.github.com"
		if cfg.GitHub != nil && strings.TrimSpace(cfg.GitHub.APIURL) != "" {
			api = strings.TrimRight(strings.TrimSpace(cfg.GitHub.APIURL), "/")
		}
		return "github:" + api, nil
	case "wechat_mp":
		if cfg.WeChatMP == nil || strings.TrimSpace(cfg.WeChatMP.AppID) == "" {
			return "", ErrSourceInvalid
		}
		return "wechat_mp:" + strings.TrimSpace(cfg.WeChatMP.AppID), nil
	case "wechat_web":
		if cfg.WeChatWeb == nil || strings.TrimSpace(cfg.WeChatWeb.AppID) == "" {
			return "", ErrSourceInvalid
		}
		return "wechat_web:" + strings.TrimSpace(cfg.WeChatWeb.AppID), nil
	case "alipay":
		if cfg.Alipay == nil || strings.TrimSpace(cfg.Alipay.AppID) == "" {
			return "", ErrSourceInvalid
		}
		sandbox := ""
		if cfg.Alipay.Sandbox {
			sandbox = "|sandbox"
		}
		return "alipay:" + strings.TrimSpace(cfg.Alipay.AppID) + sandbox, nil
	default:
		return "", ErrSourceInvalid
	}
}

// ProviderType 从配置推断适配器类型，供只拿到 cfg 的旧调用点使用。
// 生产服务始终传入 provider.Type；这里只为兼容既有 seam，不猜测空配置。
func ProviderType(cfg domain.IdPConfig) string {
	switch {
	case cfg.OIDC != nil:
		return "oidc"
	case cfg.SAML != nil:
		return "saml"
	case cfg.LDAP != nil:
		return "ldap"
	case cfg.CAS != nil:
		return "cas"
	case cfg.GitHub != nil:
		return "github"
	case cfg.WeChatMP != nil:
		return "wechat_mp"
	case cfg.WeChatWeb != nil:
		return "wechat_web"
	case cfg.Alipay != nil:
		return "alipay"
	default:
		return ""
	}
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes":
		return true
	default:
		return false
	}
}

// VerifiedClaims 只接受来自已验证外部认证的显式布尔声明；缺失或未确认一律 false。
func VerifiedClaims(ident *domain.FederatedIdentity) (email, phone bool) {
	if ident == nil {
		return false, false
	}
	email = truthy(ident.Claims["email_verified"])
	phone = truthy(ident.Claims["phone_verified"]) || truthy(ident.Claims["phone_number_verified"])
	return email, phone
}

// Fingerprint 把一次性 state/nonce 变成可审计但不能回放的指纹。
func Fingerprint(value string) string {
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func encodeMetadata(src Source, ident *domain.FederatedIdentity, ev Evidence) (string, error) {
	claims := map[string]string{}
	if ident != nil {
		for k, v := range ident.Claims {
			claims[k] = v
		}
	}
	raw, err := json.Marshal(Metadata{
		SourceNamespace: src.Namespace, VerifiedEmail: src.VerifiedEmail,
		VerifiedPhone: src.VerifiedPhone, BindingMethod: ev.Method,
		CredentialVersion: ev.CredentialVersion, StateFingerprint: ev.StateFingerprint,
		NonceFingerprint: ev.NonceFingerprint, ActorID: ev.ActorID,
		ConfirmedAt: time.Now().UTC(), Claims: claims,
	})
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// DecodeMetadata 读取绑定元数据；无法解析时返回错误而不是把内容当作空绑定。
func DecodeMetadata(raw string) (Metadata, error) {
	var md Metadata
	if raw == "" {
		return md, nil
	}
	if err := json.Unmarshal([]byte(raw), &md); err != nil {
		return Metadata{}, err
	}
	return md, nil
}

// BindingStore 是唯一写 identities 的权威仓储。
type BindingStore struct{ store *db.Store }

func NewBindingStore(store *db.Store) *BindingStore {
	if store == nil {
		panic("federation: db store is required")
	}
	return &BindingStore{store: store}
}

func (b *BindingStore) scoped(ctx context.Context, tenantID string) (*gorm.DB, error) {
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return db.QueryTenant(bound, b.store)
}

// Resolve 按稳定来源解析用户。未绑定时只有在显式开启 JIT 且邮箱不属于任何既有账号
// 时才创建账号；新账号不加入组织、不获得角色。
func (b *BindingStore) Resolve(ctx context.Context, tenantID string, src Source, cfg domain.IdPConfig, ident *domain.FederatedIdentity) (*domain.User, error) {
	if b == nil {
		return nil, errors.New("federation: binding store not configured")
	}
	if err := src.Validate(); err != nil {
		return nil, err
	}
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	scoped, err := b.scoped(bound, tenantID)
	if err != nil {
		return nil, err
	}
	var link domain.Identity
	err = scoped.Where("provider = ? AND source_namespace = ? AND external_id = ? AND status = ?",
		src.ProviderKey, src.Namespace, src.Subject, IdentityActive).First(&link).Error
	if err == nil {
		var user domain.User
		if err := scoped.Where("id = ? AND deleted_at IS NULL AND status = ?", link.UserID, domain.AccountActive).First(&user).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, ErrAccountNotActive
			}
			return nil, err
		}
		return &user, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	if !cfg.JITProvisioning {
		return nil, ErrIdentityNotFound
	}
	var created *domain.User
	err = b.store.Within(bound, &sql.TxOptions{Isolation: sql.LevelRepeatableRead}, func(txCtx context.Context) error {
		tx, err := b.scoped(txCtx, tenantID)
		if err != nil {
			return err
		}
		if ident != nil && ident.Email != "" {
			// 邮箱已被任何账号占用都不建号：声明是否验证都不能把资料相似
			// 变成账号接管，且数据库唯一索引冲突不应作为隐式合并的证据。
			// 检查必须与建号处于同一事务，避免并发预置绕过占用判定。
			var existing domain.User
			err := tx.Where("lower(email) = ? AND deleted_at IS NULL", strings.ToLower(ident.Email)).First(&existing).Error
			if err == nil {
				// 邮箱相同不构成合并授权；即使该邮箱来自已验证声明也不得接管账号。
				return ErrEmailInUse
			}
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
		}
		if ident != nil && strings.TrimSpace(ident.Phone) != "" {
			var existing domain.User
			err := tx.Where("phone = ? AND deleted_at IS NULL", strings.TrimSpace(ident.Phone)).First(&existing).Error
			if err == nil {
				return ErrLinkConflict
			}
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
		}
		user, err := createUser(tx, tenantID, src, ident)
		if err != nil {
			if isDuplicate(err) {
				if ident != nil && ident.Email != "" {
					return ErrEmailInUse
				}
				return ErrLinkConflict
			}
			return err
		}
		metadata, err := encodeMetadata(src, ident, Evidence{CredentialVersion: user.CredentialVersion, Method: MethodJIT})
		if err != nil {
			return err
		}
		link, err := newIdentity(tenantID, user.ID, src, metadata)
		if err != nil {
			return err
		}
		if err := tx.Create(link).Error; err != nil {
			if isDuplicate(err) {
				return ErrLinkConflict
			}
			return err
		}
		created = user
		return nil
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

// resolveSAMLEntityID 从 SAML 配置解析权威 IdP EntityID：
// metadata_xml 中存在 EntityDescriptor.entityID 时以元数据为准，若同时显式
// 配置了 entity_id 且两者不相等则拒绝（防止替换元数据冒用旧命名空间）。
func resolveSAMLEntityID(cfg *domain.SAMLIdPConfig) (string, error) {
	explicit := strings.TrimSpace(cfg.EntityID)
	metaID := parseSAMLMetadataEntityID(cfg.MetadataXML)
	if metaID != "" {
		if explicit != "" && explicit != metaID {
			return "", ErrSourceInvalid
		}
		return metaID, nil
	}
	if explicit == "" {
		return "", ErrSourceInvalid
	}
	return explicit, nil
}

func parseSAMLMetadataEntityID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var doc struct {
		EntityID string `xml:"entityID,attr"`
	}
	if err := xml.Unmarshal([]byte(raw), &doc); err != nil {
		return ""
	}
	return strings.TrimSpace(doc.EntityID)
}

func isDuplicate(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "duplicate key") || strings.Contains(msg, "duplicate entry")
}

func createUser(tx *gorm.DB, tenantID string, src Source, ident *domain.FederatedIdentity) (*domain.User, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	user := newJITUser(tenantID, src, ident, secret, time.Now().UTC())
	if err := tx.Create(user).Error; err != nil {
		return nil, err
	}
	return user, nil
}

func newJITUser(tenantID string, src Source, ident *domain.FederatedIdentity, secret []byte, now time.Time) *domain.User {
	// A generated secret that the user never receives is not a local login factor.
	// JIT provisions only the external binding; local credentials need enrollment
	// or an explicitly authorized account recovery operation.
	username := ""
	if ident != nil {
		username = strings.ToLower(ident.Email)
		if idx := strings.IndexByte(username, '@'); idx > 0 {
			username = username[:idx]
		}
		if username == "" {
			username = strings.ToLower(src.Subject)
		}
		username = strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
				return r
			}
			return -1
		}, username)
	}
	if username == "" {
		username = "user"
	}
	// users.username 列上限为 VARCHAR(64)；后缀 "-" + 6 字符 base64 共 7 字节，前缀截断至 57 字节。
	if len(username) > 57 {
		username = username[:57]
	}
	username = fmt.Sprintf("%s-%s", username, base64.RawURLEncoding.EncodeToString(secret[:4]))
	user := &domain.User{
		ID:       "u_" + base64.RawURLEncoding.EncodeToString(secret[:12]),
		TenantID: tenantID, Username: username,
		Status: domain.AccountActive, CredentialVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
	if ident != nil {
		user.Email = strings.ToLower(ident.Email)
		user.Phone = ident.Phone
		user.DisplayName = ident.DisplayName
		if src.VerifiedEmail {
			user.EmailVerifiedAt = &now
		}
		if src.VerifiedPhone {
			user.PhoneVerifiedAt = &now
		}
	}
	if user.DisplayName == "" {
		user.DisplayName = username
	}
	return user
}

func newIdentity(tenantID, userID string, src Source, metadata string) (*domain.Identity, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	return &domain.Identity{
		ID: base64.RawURLEncoding.EncodeToString(id), TenantID: tenantID,
		UserID: userID, Provider: src.ProviderKey, SourceNamespace: src.Namespace,
		ExternalID: src.Subject, Metadata: metadata, Status: IdentityActive,
		CreatedAt: time.Now().UTC(),
	}, nil
}

// LookupUser 按活动绑定读取本地账号，不触发 JIT、不检查账号是否可登录：
// 仅用于登出撤销目标定位，停用/删除中的账号仍应能清理其残留会话。
func (b *BindingStore) LookupUser(ctx context.Context, tenantID string, src Source) (*domain.User, error) {
	if b == nil {
		return nil, errors.New("federation: binding store not configured")
	}
	if err := src.Validate(); err != nil {
		return nil, err
	}
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	scoped, err := b.scoped(bound, tenantID)
	if err != nil {
		return nil, err
	}
	var link domain.Identity
	err = scoped.Where("provider = ? AND source_namespace = ? AND external_id = ? AND status = ?",
		src.ProviderKey, src.Namespace, src.Subject, IdentityActive).First(&link).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrIdentityNotFound
	}
	if err != nil {
		return nil, err
	}
	var user domain.User
	err = scoped.Where("id = ? AND tenant_id = ? AND deleted_at IS NULL", link.UserID, tenantID).First(&user).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrIdentityNotFound
	}
	if err != nil {
		return nil, err
	}
	return &user, nil
}

func (b *BindingStore) activeLink(ctx context.Context, tenantID string, src Source) (*domain.Identity, error) {
	scoped, err := b.scoped(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var link domain.Identity
	err = scoped.Where("provider = ? AND source_namespace = ? AND external_id = ? AND status = ?",
		src.ProviderKey, src.Namespace, src.Subject, IdentityActive).First(&link).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &link, nil
}

func (b *BindingStore) activeUser(ctx context.Context, scoped *gorm.DB, tenantID, userID string) (*domain.User, error) {
	var user domain.User
	// 在写事务中锁定用户行，串行化同一账号的并发 Bind / Prebind / Unbind，
	// 防止并发解绑绕过最后一种登录方式保护或同来源写入双 active 行。
	err := scoped.Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("id = ? AND tenant_id = ? AND deleted_at IS NULL AND status = ?", userID, tenantID, domain.AccountActive).
		First(&user).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrAccountNotActive
	}
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// Bind 完成自助双向确认绑定：请求方先以近期真实认证确认本地账号，
// 外部 IdP 再独立确认 subject；两者都成立才写入绑定。
func (b *BindingStore) Bind(ctx context.Context, tenantID, userID string, src Source, ident *domain.FederatedIdentity, ev Evidence) error {
	if b == nil {
		return errors.New("federation: binding store not configured")
	}
	if err := src.Validate(); err != nil {
		return err
	}
	if err := RequireRecentAuth(ev); err != nil {
		return err
	}
	ev.Method = MethodSelfService
	txCtx, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	return b.store.Within(txCtx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead}, func(txCtx context.Context) error {
		tx, err := b.scoped(txCtx, tenantID)
		if err != nil {
			return err
		}
		user, err := b.activeUser(txCtx, tx, tenantID, userID)
		if err != nil {
			return err
		}
		if ev.CredentialVersion > 0 && user.CredentialVersion != ev.CredentialVersion {
			return ErrCredentialStale
		}
		link, err := b.activeLink(txCtx, tenantID, src)
		if err != nil {
			return err
		}
		if link != nil {
			if link.UserID == userID {
				return nil
			}
			return ErrLinkConflict
		}
		var sameProvider domain.Identity
		err = tx.Where("user_id = ? AND provider = ? AND source_namespace = ? AND status = ?",
			userID, src.ProviderKey, src.Namespace, IdentityActive).First(&sameProvider).Error
		if err == nil {
			return ErrLinkConflict
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		ev.CredentialVersion = user.CredentialVersion
		metadata, err := encodeMetadata(src, ident, ev)
		if err != nil {
			return err
		}
		link, err = newIdentity(tenantID, userID, src, metadata)
		if err != nil {
			return err
		}
		if err := tx.Create(link).Error; err != nil {
			if isDuplicate(err) {
				return ErrLinkConflict
			}
			return err
		}
		return nil
	})
}

// Prebind 是受控管理预置：actorID 必须由管理域的已验证身份提供，
// 且该请求已通过管理域身份映射权限判定；邮箱只作资料，不作为授权依据。
func (b *BindingStore) Prebind(ctx context.Context, tenantID, actorID, userID string, src Source, ident *domain.FederatedIdentity) error {
	if b == nil {
		return errors.New("federation: binding store not configured")
	}
	if strings.TrimSpace(actorID) == "" {
		return ErrMappingDenied
	}
	if err := src.Validate(); err != nil {
		return err
	}
	txCtx, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	return b.store.Within(txCtx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead}, func(txCtx context.Context) error {
		tx, err := b.scoped(txCtx, tenantID)
		if err != nil {
			return err
		}
		user, err := b.activeUser(txCtx, tx, tenantID, userID)
		if err != nil {
			return err
		}
		link, err := b.activeLink(txCtx, tenantID, src)
		if err != nil {
			return err
		}
		if link != nil {
			if link.UserID == userID {
				return nil
			}
			return ErrLinkConflict
		}
		// 管理员为同一用户在相同 (provider, source_namespace) 预置新外部主体时，
		// 先撤销该用户在此来源下的旧有效绑定，确保每来源至多一条 active 行。
		if err := tx.Model(&domain.Identity{}).
			Where("user_id = ? AND provider = ? AND source_namespace = ? AND status = ?",
				userID, src.ProviderKey, src.Namespace, IdentityActive).
			Update("status", IdentityRevoked).Error; err != nil {
			return err
		}
		metadata, err := encodeMetadata(src, ident, Evidence{
			CredentialVersion: user.CredentialVersion, ActorID: actorID, Method: MethodAdminPrebind,
		})
		if err != nil {
			return err
		}
		link, err = newIdentity(tenantID, userID, src, metadata)
		if err != nil {
			return err
		}
		if err := tx.Create(link).Error; err != nil {
			if isDuplicate(err) {
				return ErrLinkConflict
			}
			return err
		}
		return nil
	})
}

// Unbind 撤销当前来源绑定；保留最后一种可用登录方式的账号不被解绑。
func (b *BindingStore) Unbind(ctx context.Context, tenantID, userID, providerKey, namespace string, ev Evidence) error {
	if b == nil {
		return errors.New("federation: binding store not configured")
	}
	if providerKey == "" || namespace == "" {
		return ErrSourceInvalid
	}
	if err := RequireRecentAuth(ev); err != nil {
		return err
	}
	txCtx, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	return b.store.Within(txCtx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead}, func(txCtx context.Context) error {
		tx, err := b.scoped(txCtx, tenantID)
		if err != nil {
			return err
		}
		user, err := b.activeUser(txCtx, tx, tenantID, userID)
		if err != nil {
			return err
		}
		if ev.CredentialVersion > 0 && user.CredentialVersion != ev.CredentialVersion {
			return ErrCredentialStale
		}
		var link domain.Identity
		err = tx.Where("user_id = ? AND provider = ? AND source_namespace = ? AND status = ?",
			userID, providerKey, namespace, IdentityActive).First(&link).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrIdentityNotFound
		}
		if err != nil {
			return err
		}
		if strings.TrimSpace(user.PasswordHash) == "" {
			var others int64
			if err := tx.Model(&domain.Identity{}).Where("user_id = ? AND status = ? AND id <> ?",
				userID, IdentityActive, link.ID).Count(&others).Error; err != nil {
				return err
			}
			if others == 0 {
				return ErrLastLoginMethod
			}
		}
		return tx.Model(&domain.Identity{}).Where("id = ? AND status = ?", link.ID, IdentityActive).
			Update("status", IdentityRevoked).Error
	})
}

// ListByUser 返回用户在当前租户下的全部有效外部身份映射（按创建时间倒序）。
func (b *BindingStore) ListByUser(ctx context.Context, tenantID, userID string) ([]domain.Identity, error) {
	if b == nil {
		return nil, errors.New("federation: binding store not configured")
	}
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	scoped, err := b.scoped(bound, tenantID)
	if err != nil {
		return nil, err
	}
	var rows []domain.Identity
	if err := scoped.Where("user_id = ? AND status = ?", userID, IdentityActive).
		Order("created_at DESC").Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// AdminUnbind 由管理域已授权主体按 identityID 解除用户的外部身份映射；
// 与自助 Unbind 一致，保留最后一种可用登录方式的账号不得解绑。
func (b *BindingStore) AdminUnbind(ctx context.Context, tenantID, actorID, userID, identityID string) error {
	if b == nil {
		return errors.New("federation: binding store not configured")
	}
	if strings.TrimSpace(actorID) == "" {
		return ErrMappingDenied
	}
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(identityID) == "" {
		return ErrIdentityNotFound
	}
	txCtx, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	return b.store.Within(txCtx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead}, func(txCtx context.Context) error {
		tx, err := b.scoped(txCtx, tenantID)
		if err != nil {
			return err
		}
		user, err := b.activeUser(txCtx, tx, tenantID, userID)
		if err != nil {
			return err
		}
		var link domain.Identity
		if err := tx.Where("id = ? AND user_id = ? AND status = ?", identityID, userID, IdentityActive).
			First(&link).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrIdentityNotFound
			}
			return err
		}
		if strings.TrimSpace(user.PasswordHash) == "" {
			var others int64
			if err := tx.Model(&domain.Identity{}).Where("user_id = ? AND status = ? AND id <> ?",
				userID, IdentityActive, link.ID).Count(&others).Error; err != nil {
				return err
			}
			if others == 0 {
				return ErrLastLoginMethod
			}
		}
		return tx.Model(&domain.Identity{}).Where("id = ? AND status = ?", link.ID, IdentityActive).
			Update("status", IdentityRevoked).Error
	})
}
