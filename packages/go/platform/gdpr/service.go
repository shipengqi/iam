// Package gdpr 拥有用户数据导出与遗忘权的唯一规则：导出哪些数据、如何脱敏、
// 删除保留期多长、到期如何硬删。审计哈希链不可改写，因此审计在导出视图中
// 脱敏，存储侧只保留 pseudonymous actor_id 与安全必需的最小字段。
package gdpr

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// DefaultRetention 是软删除后到硬删除的保留期。
const DefaultRetention = 180 * 24 * time.Hour

var (
	// ErrSessionRevokerRequired 表示删除请求没有可信会话撤销入口。凭据代际
	// 只能让 token 失效，不能清理会话索引，因此这里 fail-closed。
	ErrSessionRevokerRequired = errors.New("gdpr: session revoker is required")
	// ErrAlreadyPurged 表示另一个清理器已经处理了该请求；不是失败。
	ErrAlreadyPurged = errors.New("gdpr: deletion request already purged")
)

// SessionRevoker 是删除请求对认证域的最小依赖。实现必须按租户限定范围，
// 且撤销失败必须上抛，不能把账号保留为可登录状态。
type SessionRevoker interface {
	DeleteUserSessions(ctx context.Context, tenantID, userID string) error
}

// ConsentView 是 OAuth 授权同意的最小导出视图，不导出任何 token。
type ConsentView struct {
	ClientID  string     `json:"client_id"`
	Scopes    []string   `json:"scopes"`
	GrantedAt time.Time  `json:"granted_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// AuditView 是对审计记录的脱敏投影：IP 截断、UA 转为指纹，
// actor_id 本身是 pseudonymous 标识，不含姓名/邮箱。
type AuditView struct {
	ID         string    `json:"id"`
	Action     string    `json:"action"`
	Resource   string    `json:"resource"`
	Outcome    string    `json:"outcome"`
	IP         string    `json:"ip,omitempty"`
	UserAgent  string    `json:"user_agent,omitempty"`
	OccurredAt time.Time `json:"occurred_at"`
}

// AuthenticatorView 只导出认证器的非秘密事实；TOTP 密文与恢复码摘要永不导出。
type AuthenticatorView struct {
	Kind        string     `json:"kind"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	ConfirmedAt *time.Time `json:"confirmed_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
}

// WebAuthnView 用凭据指纹代替原始 credential_id，避免导出可被重放的标识。
type WebAuthnView struct {
	CredentialFingerprint string     `json:"credential_fingerprint"`
	AuthenticatorID       string     `json:"authenticator_id,omitempty"`
	CreatedAt             time.Time  `json:"created_at"`
	LastUsedAt            *time.Time `json:"last_used_at,omitempty"`
}

// GroupMembershipView 是 SCIM 组关系的最小视图。
type GroupMembershipView struct {
	GroupID    string    `json:"group_id"`
	MemberType string    `json:"member_type"`
	CreatedAt  time.Time `json:"created_at"`
}

// ExportData 是个人数据的完整投影；密码哈希、令牌、TOTP 密文与恢复码摘要均不在其中。
type ExportData struct {
	User                domain.User                  `json:"user"`
	Memberships         []domain.UserOrg             `json:"memberships"`
	RoleBindings        []domain.RoleBinding         `json:"role_bindings"`
	GroupMemberships    []GroupMembershipView        `json:"group_memberships"`
	Identities          []domain.Identity            `json:"identities"`
	Authenticators      []AuthenticatorView          `json:"authenticators"`
	WebAuthnCredentials []WebAuthnView               `json:"webauthn_credentials"`
	OAuthGrants         []ConsentView                `json:"oauth_grants"`
	TermsAcceptances    []domain.UserTermsAcceptance `json:"terms_acceptances"`
	SCIMExternalID      *string                      `json:"scim_external_id,omitempty"`
	Audit               []AuditView                  `json:"audit"`
}

// AuditFact 是删除请求、账号软删与持久审计同事务提交的最小事实集。
// ActorID 是发起删除的账号本人；IP/UserAgent 来自可信请求上下文。
type AuditFact struct {
	ActorID   string
	Action    string
	Resource  string
	Outcome   string
	IP        string
	UserAgent string
	Details   map[string]any
}

// RequestMeta 是删除请求的来源信息，只进入审计事实，不参与授权判定。
type RequestMeta struct {
	IP        string
	UserAgent string
}

// Store 是导出与删除的持久化 seam。
type Store interface {
	Export(ctx context.Context, tenantID, userID string) (ExportData, error)
	// RequestDeletion 在同一数据库事务内登记删除请求、软删账号、递增凭据代际、
	// 推进 policy_version 并写入审计事实，返回已持久化的保留截止时间。
	// 重复请求幂等，不覆盖原保留期。
	RequestDeletion(ctx context.Context, request domain.DeletionRequest, audit AuditFact) (time.Time, error)
	Due(ctx context.Context, now time.Time, limit int) ([]domain.DeletionRequest, error)
	Purge(ctx context.Context, request domain.DeletionRequest) error
}

// Service 拥有导出投影、脱敏与保留期规则。
type Service struct {
	store     Store
	sessions  SessionRevoker
	retention time.Duration
	now       func() time.Time
}

func New(store Store, sessions SessionRevoker) *Service {
	if store == nil {
		panic("gdpr: store is required")
	}
	if sessions == nil {
		panic("gdpr: session revoker is required")
	}
	return &Service{store: store, sessions: sessions, retention: DefaultRetention, now: time.Now}
}

func NewWithConfig(store Store, sessions SessionRevoker, retention time.Duration, now func() time.Time) *Service {
	s := New(store, sessions)
	if retention > 0 {
		s.retention = retention
	}
	if now != nil {
		s.now = now
	}
	return s
}

// Export 返回 JSON 或 CSV。格式不在允许集合内时返回 400，不猜默认格式。
func (s *Service) Export(ctx context.Context, tenantID, userID, format string) ([]byte, string, error) {
	data, err := s.store.Export(ctx, tenantID, userID)
	if err != nil {
		return nil, "", err
	}
	data.Audit = redactAudit(data.Audit)
	switch strings.ToLower(format) {
	case "", "json":
		body, err := json.MarshalIndent(data, "", "  ")
		return body, "application/json; charset=utf-8", err
	case "csv":
		body, err := encodeCSV(data)
		return body, "text/csv; charset=utf-8", err
	default:
		return nil, "", response.NewAPIError(response.CodeValidation, "unsupported export format", nil)
	}
}

// RequestDeletion 在同一数据库事务内登记删除请求、软删账号、递增凭据代际、
// 推进 policy_version 并写入持久审计；提交成功后再清理 Redis 会话。
// 提交前的任何失败都回滚全部数据库事实，当前会话仍有效、可安全重试；
// 提交后的 Redis 清理是幂等的后置步骤，失败只记录可观测告警，不撤销已提交的删除。
func (s *Service) RequestDeletion(ctx context.Context, tenantID, userID string, meta ...RequestMeta) (time.Time, error) {
	if s.sessions == nil {
		return time.Time{}, ErrSessionRevokerRequired
	}
	now := s.now().UTC()
	id, err := newID()
	if err != nil {
		return time.Time{}, err
	}
	retainUntil := now.Add(s.retention)
	request := domain.DeletionRequest{
		ID: id, TenantID: tenantID, UserID: userID,
		RequestedAt: now, RetainUntil: retainUntil, Status: "pending",
	}
	var requestMeta RequestMeta
	if len(meta) > 0 {
		requestMeta = meta[0]
	}
	audit := AuditFact{
		ActorID: userID, Action: "user.deletion_requested",
		Resource: userID, Outcome: "success",
		IP: requestMeta.IP, UserAgent: requestMeta.UserAgent,
		Details: map[string]any{"retain_until": retainUntil.UTC().Format("2006-01-02T15:04:05Z")},
	}
	persisted, err := s.store.RequestDeletion(ctx, request, audit)
	if err != nil {
		var apiErr *response.APIError
		if errors.As(err, &apiErr) && apiErr != nil {
			return time.Time{}, apiErr
		}
		unavailable := response.NewAPIError(response.CodeStateUnavailable,
			"deletion request could not be persisted", nil)
		unavailable.Cause = err
		return time.Time{}, unavailable
	}
	// 权威状态（软删 + 凭据代际 + policy_version + 审计）已提交；Redis 清理
	// 失败不会让已删账号重新可用，记录后可安全重试（DeleteUserSessions 幂等）。
	// 使用不随请求取消的独立超时，避免客户端断开让后置清理被跳过。
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.sessions.DeleteUserSessions(cleanupCtx, tenantID, userID); err != nil {
		slog.Warn("gdpr: post-commit session cleanup failed",
			"tenant", tenantID, "user", userID, "error", err)
	}
	if persisted.IsZero() {
		persisted = retainUntil
	}
	return persisted, nil
}

// PurgeDue 处理到期请求，返回本次硬删的用户数。并发清理器重复取到同一行时，
// 只有一个计入结果，另一个按 ErrAlreadyPurged 跳过。
func (s *Service) PurgeDue(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		limit = 100
	}
	requests, err := s.store.Due(ctx, s.now().UTC(), limit)
	if err != nil {
		return 0, err
	}
	purged := 0
	for _, request := range requests {
		if err := s.store.Purge(ctx, request); err != nil {
			if errors.Is(err, ErrAlreadyPurged) {
				continue
			}
			return purged, err
		}
		purged++
	}
	return purged, nil
}

func redactAudit(rows []AuditView) []AuditView {
	out := make([]AuditView, 0, len(rows))
	for _, row := range rows {
		row.IP = redactIP(row.IP)
		row.UserAgent = fingerprint(row.UserAgent)
		out = append(out, row)
	}
	return out
}

func redactIP(value string) string {
	ip := net.ParseIP(value)
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.0", v4[0], v4[1], v4[2])
	}
	// IPv6 统一保留 /64 网络前缀并清零主机位，压缩写法（如 2001:db8::1）
	// 也必须真正脱敏，不能按字符串分段猜前缀。
	masked := ip.Mask(net.CIDRMask(64, 128))
	if masked == nil {
		return ""
	}
	return masked.String()
}

func fingerprint(value string) string {
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(sum[:])[:16]
}

func encodeCSV(data ExportData) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"section", "field", "value"})
	add := func(section, field, value string) {
		_ = w.Write([]string{section, field, value})
	}
	add("user", "id", data.User.ID)
	add("user", "username", data.User.Username)
	add("user", "email", data.User.Email)
	add("user", "phone", data.User.Phone)
	add("user", "display_name", data.User.DisplayName)
	add("user", "created_at", data.User.CreatedAt.Format(time.RFC3339Nano))
	for _, row := range data.Memberships {
		add("membership", "org_id", row.OrgID)
	}
	for _, row := range data.RoleBindings {
		add("role_binding", "role_id", row.RoleID)
	}
	for _, row := range data.GroupMemberships {
		add("group_membership", row.GroupID, row.MemberType+"\t"+row.CreatedAt.Format(time.RFC3339Nano))
	}
	for _, row := range data.Identities {
		add("identity", row.Provider, row.ExternalID+"\t"+row.Status)
	}
	for _, row := range data.Authenticators {
		add("authenticator", row.Kind, row.Status+"\t"+row.CreatedAt.Format(time.RFC3339Nano))
	}
	for _, row := range data.WebAuthnCredentials {
		add("webauthn", row.CredentialFingerprint, row.AuthenticatorID)
	}
	for _, row := range data.OAuthGrants {
		add("oauth_grant", row.ClientID, strings.Join(row.Scopes, ","))
	}
	for _, row := range data.TermsAcceptances {
		add("terms", row.VersionID, row.AcceptedAt.Format(time.RFC3339Nano))
	}
	if data.SCIMExternalID != nil {
		add("scim", "external_id", *data.SCIMExternalID)
	}
	for _, row := range data.Audit {
		add("audit", row.Action, row.OccurredAt.Format(time.RFC3339Nano)+"\t"+row.IP+"\t"+row.UserAgent)
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func newID() (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("gdpr: generate id: %w", err)
	}
	return "dr_" + hex.EncodeToString(buf), nil
}
