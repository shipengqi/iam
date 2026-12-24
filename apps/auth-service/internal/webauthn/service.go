package webauthn

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	lib "github.com/go-webauthn/webauthn/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
)

// Config 是 Relying Party 配置，RPID/Origin 必须与浏览器访问地址一致。
type Config struct {
	RPID          string
	RPDisplayName string
	RPOrigins     []string
	SessionTTL    time.Duration
}

// Manager 编排 Passkey 注册与断言认证。
type Manager struct {
	wa       *lib.WebAuthn
	users    UserStore
	creds    CredentialStore
	sessions SessionStore
	ttl      time.Duration
}

func NewManager(cfg Config, users UserStore, creds CredentialStore, sessions SessionStore) (*Manager, error) {
	if len(cfg.RPOrigins) == 0 {
		return nil, errors.New("webauthn: RPOrigins is required")
	}
	wa, err := lib.New(&lib.Config{
		RPID:                  cfg.RPID,
		RPDisplayName:         cfg.RPDisplayName,
		RPOrigins:             cfg.RPOrigins,
		AttestationPreference: protocol.PreferNoAttestation,
	})
	if err != nil {
		return nil, err
	}
	ttl := cfg.SessionTTL
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	return &Manager{wa: wa, users: users, creds: creds, sessions: sessions, ttl: ttl}, nil
}

type waUser struct {
	user  *domain.User
	creds []lib.Credential
}

func (u *waUser) WebAuthnID() []byte                    { return []byte(u.user.ID) }
func (u *waUser) WebAuthnName() string                  { return u.user.Username }
func (u *waUser) WebAuthnDisplayName() string           { return u.user.DisplayName }
func (u *waUser) WebAuthnCredentials() []lib.Credential { return u.creds }

// CredentialInfo 是管理端可见的凭据摘要。
type CredentialInfo struct {
	CredentialID string   `json:"credential_id"`
	Transports   []string `json:"transports,omitempty"`
	SignCount    uint32   `json:"sign_count"`
}

func base64url(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func (m *Manager) loadUser(ctx context.Context, tenantID, userID string) (*waUser, error) {
	u, err := m.users.GetByID(ctx, tenantID, userID)
	if err != nil {
		return nil, err
	}
	if !u.CanAuthenticate() {
		return nil, ErrUserDisabled
	}
	creds, err := m.creds.List(ctx, tenantID, userID)
	if err != nil {
		return nil, err
	}
	return &waUser{user: u, creds: creds}, nil
}

// BeginRegistration 生成注册选项，返回一次性 session_id 与浏览器可直用的 publicKey 选项。
func (m *Manager) BeginRegistration(ctx context.Context, tenantID, userID string) (any, string, error) {
	u, err := m.loadUser(ctx, tenantID, userID)
	if err != nil {
		return nil, "", err
	}
	creation, session, err := m.wa.BeginRegistration(u)
	if err != nil {
		return nil, "", err
	}
	id, err := NewSessionID()
	if err != nil {
		return nil, "", err
	}
	if err := m.sessions.Save(ctx, tenantID, CeremonyRegistration, id, *session, m.ttl); err != nil {
		return nil, "", err
	}
	return creation.Response, id, nil
}

// FinishRegistration 校验 attestation 并持久化凭据。response 为浏览器返回的完整 PublicKeyCredential JSON。
//
// 返回提交后的凭据代际：注册会递增账号代际（与凭据在同一事务提交），调用方
// 必须用它重签自己的会话，否则这次变更会立刻把调用方自己判为旧代际（AUTH-25）。
func (m *Manager) FinishRegistration(ctx context.Context, tenantID, userID, sessionID string, response json.RawMessage) (int64, error) {
	session, err := m.sessions.Take(ctx, tenantID, CeremonyRegistration, sessionID)
	if err != nil {
		return 0, err
	}
	if !bytes.Equal(session.UserID, []byte(userID)) {
		return 0, ErrSessionInvalid
	}
	u, err := m.loadUser(ctx, tenantID, userID)
	if err != nil {
		return 0, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return 0, err
	}
	cred, err := m.wa.CreateCredential(u, session, parsed)
	if err != nil {
		return 0, err
	}
	exists, err := m.creds.Exists(ctx, tenantID, cred.ID)
	if err != nil {
		return 0, err
	}
	if exists {
		return 0, ErrCredentialExists
	}
	if err := m.creds.Save(ctx, tenantID, userID, cred); err != nil {
		return 0, err
	}
	return m.credentialVersion(ctx, tenantID, userID)
}

// BeginLogin 按用户标识生成断言选项。邮箱标识自动去空白并小写化，与账密登录口径一致。
func (m *Manager) BeginLogin(ctx context.Context, tenantID, identifier string) (any, string, error) {
	identifier = strings.TrimSpace(identifier)
	if strings.Contains(identifier, "@") {
		identifier = strings.ToLower(identifier)
	}
	u, err := m.users.FindByIdentifier(ctx, tenantID, identifier)
	if err != nil {
		return nil, "", err
	}
	return m.BeginLoginForUser(ctx, tenantID, u.ID)
}

// BeginLoginForUser 按权威 userID 生成断言选项，供受限 MFA 事务（密码+安全密钥）使用。
func (m *Manager) BeginLoginForUser(ctx context.Context, tenantID, userID string) (any, string, error) {
	waUser, err := m.loadUser(ctx, tenantID, userID)
	if err != nil {
		return nil, "", err
	}
	if len(waUser.creds) == 0 {
		return nil, "", ErrCredentialUnknown
	}
	assertion, session, err := m.wa.BeginLogin(waUser)
	if err != nil {
		return nil, "", err
	}
	id, err := NewSessionID()
	if err != nil {
		return nil, "", err
	}
	if err := m.sessions.Save(ctx, tenantID, CeremonyLogin, id, *session, m.ttl); err != nil {
		return nil, "", err
	}
	return assertion.Response, id, nil
}

// FinishLogin 校验断言签名，更新签名计数器并返回认证通过的用户。
func (m *Manager) FinishLogin(ctx context.Context, tenantID, sessionID string, response json.RawMessage) (*domain.User, error) {
	user, _, err := m.FinishLoginWithEvidence(ctx, tenantID, sessionID, response)
	return user, err
}

// FinishLoginWithEvidence 额外返回本次断言是否完成了用户验证（UV）。
//
// UV 是「本次」事实：注册时或历史断言里的 UV 不能代替它（ADR-0009）。
// 只有本次 UV 成立时，独立 Passkey 才能单独满足 MFA；仅 UP 的断言只能与
// 密码等独立因子组合。
func (m *Manager) FinishLoginWithEvidence(ctx context.Context, tenantID, sessionID string, response json.RawMessage) (*domain.User, bool, error) {
	session, err := m.sessions.Take(ctx, tenantID, CeremonyLogin, sessionID)
	if err != nil {
		return nil, false, err
	}
	userID := string(session.UserID)
	if userID == "" {
		return nil, false, ErrSessionInvalid
	}
	u, err := m.loadUser(ctx, tenantID, userID)
	if err != nil {
		return nil, false, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return nil, false, err
	}
	cred, err := m.wa.ValidateLogin(u, session, parsed)
	if err != nil {
		return nil, false, err
	}
	// 签名计数器没有前进：签名本身合法，但同一私钥可能已被复制到第二台设备。
	// 接受这次断言等于让两个持有者都能通过校验，因此 fail-closed，并且不写回
	// 计数器——保留原值才能让后续每一次断言继续触发同一个判定，直到用户
	// 用其它方式登录并删除这把 Passkey。
	if cred.Authenticator.CloneWarning {
		slog.Warn("webauthn: assertion rejected, authenticator signature counter did not advance",
			"tenant", tenantID, "user", userID)
		return nil, false, ErrCloneWarning
	}
	if err := m.creds.Update(ctx, tenantID, userID, cred); err != nil {
		return nil, false, err
	}
	return u.user, cred.Flags.UserVerified, nil
}

// credentialVersion 读取变更后的权威凭据代际。
//
// 代际由存储层在与凭据同一事务里递增，Manager 不自造新值：只读回权威事实，
// 让「凭据集已变」与「会话该换哪个代际」永远来自同一处。
func (m *Manager) credentialVersion(ctx context.Context, tenantID, userID string) (int64, error) {
	u, err := m.users.GetByID(ctx, tenantID, userID)
	if err != nil {
		return 0, err
	}
	return u.CredentialVersion, nil
}

// ListCredentials 返回可展示的凭据摘要（不暴露公钥与 attestation 私钥材料）。
func (m *Manager) ListCredentials(ctx context.Context, tenantID, userID string) ([]CredentialInfo, error) {
	creds, err := m.creds.List(ctx, tenantID, userID)
	if err != nil {
		return nil, err
	}
	out := make([]CredentialInfo, 0, len(creds))
	for _, cred := range creds {
		transports := make([]string, 0, len(cred.Transport))
		for _, t := range cred.Transport {
			transports = append(transports, string(t))
		}
		out = append(out, CredentialInfo{
			CredentialID: base64url(cred.ID),
			Transports:   transports,
			SignCount:    cred.Authenticator.SignCount,
		})
	}
	return out, nil
}

// DeleteCredential 删除（撤销）一把 Passkey，并返回提交后的凭据代际。
// 与注册同理：撤销同样递增账号代际，调用方需要用它重签自己的会话。
func (m *Manager) DeleteCredential(ctx context.Context, tenantID, userID string, credentialID []byte) (int64, error) {
	if err := m.creds.Delete(ctx, tenantID, userID, credentialID); err != nil {
		return 0, err
	}
	return m.credentialVersion(ctx, tenantID, userID)
}
