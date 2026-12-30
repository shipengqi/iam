package gdpr

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// GormStore 是生产持久化 adapter。导出与删除请求走租户句柄；到期清理是
// 平台级任务，用显式 reason 的系统句柄，并在每条 SQL 上带 tenant_id。
type GormStore struct {
	store *db.Store
}

func NewGormStore(store *db.Store) *GormStore {
	if store == nil {
		panic("gdpr: db store is required")
	}
	return &GormStore{store: store}
}

func (s *GormStore) tenantQuery(ctx context.Context, tenantID string) (*gorm.DB, error) {
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return db.QueryTenant(bound, s.store)
}

func (s *GormStore) systemQuery(ctx context.Context) (*gorm.DB, error) {
	spec, err := db.System("gdpr.purge")
	if err != nil {
		return nil, err
	}
	return s.store.Query(domain.WithSystemCall(ctx), spec)
}

func (s *GormStore) Export(ctx context.Context, tenantID, userID string) (ExportData, error) {
	var out ExportData
	q, err := s.tenantQuery(ctx, tenantID)
	if err != nil {
		return out, err
	}
	if err := q.Where("id = ?", userID).First(&out.User).Error; err != nil {
		return out, err
	}
	if err := q.Where("user_id = ?", userID).Find(&out.Memberships).Error; err != nil {
		return out, err
	}
	if err := q.Where("user_id = ?", userID).Find(&out.RoleBindings).Error; err != nil {
		return out, err
	}
	if err := q.Where("user_id = ?", userID).Find(&out.Identities).Error; err != nil {
		return out, err
	}
	// SCIM 组关系是 (tenant_id, group_id, member_id, member_type) 桥表，
	// 没有 user_id 列，也没有 GroupMembershipView 对应的表名：必须显式指定
	// scim_group_members 并按 member_id 过滤，否则查询会命中不存在的视图表。
	if err := q.Table("scim_group_members").
		Select("group_id, member_type, created_at").
		Where("member_id = ? AND member_type = ?", userID, "User").
		Find(&out.GroupMemberships).Error; err != nil {
		return out, err
	}

	var authenticators []struct {
		Kind        string     `gorm:"column:kind"`
		Status      string     `gorm:"column:status"`
		CreatedAt   time.Time  `gorm:"column:created_at"`
		ConfirmedAt *time.Time `gorm:"column:confirmed_at"`
		RevokedAt   *time.Time `gorm:"column:revoked_at"`
	}
	if err := q.Table("authenticators").
		Select("kind, status, created_at, confirmed_at, revoked_at").
		Where("user_id = ?", userID).Find(&authenticators).Error; err != nil {
		return out, err
	}
	for _, row := range authenticators {
		out.Authenticators = append(out.Authenticators, AuthenticatorView{
			Kind: row.Kind, Status: row.Status, CreatedAt: row.CreatedAt,
			ConfirmedAt: row.ConfirmedAt, RevokedAt: row.RevokedAt,
		})
	}

	var webAuthn []struct {
		CredentialID    []byte     `gorm:"column:credential_id"`
		AuthenticatorID string     `gorm:"column:authenticator_id"`
		CreatedAt       time.Time  `gorm:"column:created_at"`
		LastUsedAt      *time.Time `gorm:"column:last_used_at"`
	}
	if err := q.Table("webauthn_credentials").
		Select("credential_id, authenticator_id, created_at, last_used_at").
		Where("user_id = ?", userID).Find(&webAuthn).Error; err != nil {
		return out, err
	}
	for _, row := range webAuthn {
		out.WebAuthnCredentials = append(out.WebAuthnCredentials, WebAuthnView{
			CredentialFingerprint: fingerprint(string(row.CredentialID)),
			AuthenticatorID:       row.AuthenticatorID,
			CreatedAt:             row.CreatedAt,
			LastUsedAt:            row.LastUsedAt,
		})
	}

	var ext domain.SCIMUserExt
	if err := q.Where("user_id = ?", userID).First(&ext).Error; err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return out, err
		}
	} else {
		out.SCIMExternalID = ext.ExternalID
	}

	type grantRow struct {
		ClientID  string     `gorm:"column:client_id"`
		Scopes    string     `gorm:"column:scopes"`
		GrantedAt time.Time  `gorm:"column:granted_at"`
		RevokedAt *time.Time `gorm:"column:revoked_at"`
	}
	var grants []grantRow
	if err := q.Table("oauth_grants").Where("user_id = ?", userID).Find(&grants).Error; err != nil {
		return out, err
	}
	for _, row := range grants {
		view := ConsentView{
			ClientID:  row.ClientID,
			Scopes:    parseGrantScopes(row.Scopes),
			GrantedAt: row.GrantedAt,
			RevokedAt: row.RevokedAt,
		}
		out.OAuthGrants = append(out.OAuthGrants, view)
	}
	if err := q.Where("user_id = ?", userID).Find(&out.TermsAcceptances).Error; err != nil {
		return out, err
	}

	var logs []domain.AuditLog
	if err := q.Where("actor_id = ?", userID).Order("created_at DESC").Limit(1000).Find(&logs).Error; err != nil {
		return out, err
	}
	for _, row := range logs {
		out.Audit = append(out.Audit, AuditView{
			ID: row.EventID, Action: row.Action, Resource: row.Target, Outcome: auditOutcome(row.Metadata),
			IP: row.IP, UserAgent: row.UserAgent, OccurredAt: row.CreatedAt,
		})
	}
	return out, nil
}

// RequestDeletion 在单事务内登记删除请求、软删账号、递增凭据代际、推进
// policy_version 并写入持久审计事实。重复请求由 uow 的操作回执幂等重放，
// 不重复写审计、不再次递增版本、不覆盖原保留期。
func (s *GormStore) RequestDeletion(ctx context.Context, request domain.DeletionRequest, audit AuditFact) (time.Time, error) {
	bound, err := db.BindTenant(ctx, request.TenantID)
	if err != nil {
		return time.Time{}, err
	}
	actor := audit.ActorID
	if actor == "" {
		actor = request.UserID
	}
	action := audit.Action
	if action == "" {
		action = "user.deletion_requested"
	}
	resource := audit.Resource
	if resource == "" {
		resource = request.UserID
	}
	outcome := audit.Outcome
	if outcome == "" {
		outcome = "success"
	}
	input, err := json.Marshal(map[string]string{"user_id": request.UserID})
	if err != nil {
		return time.Time{}, err
	}
	actorCtx := domain.WithIdentityTenant(domain.WithUser(bound, actor), request.TenantID)
	result, err := uow.New(s.store).Execute(actorCtx, uow.Request{
		Action:      action,
		Affected:    []string{request.UserID},
		OperationID: "deletion_request",
		Input:       input,
		Policy:      true,
		Audit: &uow.AuditFact{
			Resource: resource, Outcome: outcome, Details: audit.Details,
			IP: audit.IP, UserAgent: audit.UserAgent,
		},
	}, func(txctx context.Context) (json.RawMessage, error) {
		q, err := db.QueryTenant(txctx, s.store)
		if err != nil {
			return nil, err
		}
		return requestDeletionTx(q, request)
	})
	if err != nil {
		return time.Time{}, err
	}
	var stored struct {
		RetainUntil time.Time `json:"retain_until"`
	}
	if err := json.Unmarshal(result.Value, &stored); err != nil || stored.RetainUntil.IsZero() {
		return request.RetainUntil, nil
	}
	return stored.RetainUntil, nil
}

func requestDeletionTx(q *gorm.DB, request domain.DeletionRequest) (json.RawMessage, error) {
	var pending int64
	if err := q.Model(&domain.DeletionRequest{}).
		Where("user_id = ? AND status = ?", request.UserID, "pending").Count(&pending).Error; err != nil {
		return nil, err
	}
	var user domain.User
	err := q.Where("id = ?", request.UserID).First(&user).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		if pending > 0 {
			return existingDeletionResult(q, request)
		}
		return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return nil, err
	}
	if err := q.Clauses(clause.OnConflict{DoNothing: true}).Create(&request).Error; err != nil {
		return nil, err
	}
	res := q.Model(&domain.User{}).
		Where("tenant_id = ? AND id = ?", request.TenantID, request.UserID).
		Updates(map[string]any{
			"deleted_at":         time.Now().UTC(),
			"credential_version": gorm.Expr("credential_version + 1"),
			"version":            gorm.Expr("version + 1"),
		})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		if pending > 0 {
			return existingDeletionResult(q, request)
		}
		return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	return json.Marshal(map[string]any{
		"request_id": request.ID, "retain_until": request.RetainUntil,
	})
}

func existingDeletionResult(q *gorm.DB, request domain.DeletionRequest) (json.RawMessage, error) {
	var existing domain.DeletionRequest
	if err := q.Where("user_id = ? AND status = ?", request.UserID, "pending").First(&existing).Error; err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"request_id": existing.ID, "retain_until": existing.RetainUntil,
	})
}

func (s *GormStore) Due(ctx context.Context, now time.Time, limit int) ([]domain.DeletionRequest, error) {
	q, err := s.systemQuery(ctx)
	if err != nil {
		return nil, err
	}
	var requests []domain.DeletionRequest
	if err := q.Where("status = ? AND retain_until <= ?", "pending", now).
		Order("retain_until ASC").Limit(limit).Find(&requests).Error; err != nil {
		return nil, err
	}
	return requests, nil
}

// Purge 删除用户的可识别业务数据，保留审计哈希链与删除请求事实。
// 表顺序遵循外键依赖；两条子查询分别处理没有 user_id 列的桥表。
// 清理角色绑定/成员关系会改变授权面，因此与 policy_version 递增、策略提示和
// 持久审计事实在同一事务提交；并发清理器重复取到同一行时按 ErrAlreadyPurged 跳过。
func (s *GormStore) Purge(ctx context.Context, request domain.DeletionRequest) error {
	bound, err := db.BindTenant(ctx, request.TenantID)
	if err != nil {
		return err
	}
	_, err = uow.New(s.store).Execute(bound, uow.Request{
		Action:   "user.purged",
		Affected: []string{request.UserID},
		Policy:   true,
		Audit: &uow.AuditFact{
			Resource: request.UserID,
			Outcome:  "success",
			Details:  map[string]any{"stage": "purge", "request_id": request.ID},
		},
	}, func(txctx context.Context) (json.RawMessage, error) {
		q, err := s.systemQuery(txctx)
		if err != nil {
			return nil, err
		}
		current, err := lockDeletionRequest(q, request.TenantID, request.ID)
		if err != nil {
			return nil, err
		}
		if current.Status != "pending" {
			return nil, ErrAlreadyPurged
		}
		for _, statement := range purgeStatements(request.TenantID, request.UserID) {
			if err := q.Exec(statement[0].(string), statement[1].([]any)...).Error; err != nil {
				return nil, err
			}
		}
		if err := q.Unscoped().Where("tenant_id = ? AND id = ?", request.TenantID, request.UserID).
			Delete(&domain.User{}).Error; err != nil {
			return nil, err
		}
		completed := time.Now().UTC()
		res := q.Model(&domain.DeletionRequest{}).
			Where("id = ? AND tenant_id = ? AND status = ?", request.ID, request.TenantID, "pending").
			Updates(map[string]any{"status": "purged", "completed_at": completed})
		if res.Error != nil {
			return nil, res.Error
		}
		if res.RowsAffected == 0 {
			return nil, ErrAlreadyPurged
		}
		return json.RawMessage(`{"purged":true}`), nil
	})
	return err
}

// lockDeletionRequest 对请求行加 FOR UPDATE SKIP LOCKED：并发清理器不会同时
// 处理同一请求；抢不到锁的实例直接按已处理跳过。
func lockDeletionRequest(tx *gorm.DB, tenantID, requestID string) (domain.DeletionRequest, error) {
	var current domain.DeletionRequest
	err := tx.Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"}).
		Where("id = ? AND tenant_id = ?", requestID, tenantID).
		First(&current).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return current, ErrAlreadyPurged
	}
	return current, err
}

// purgeStatements 按外键依赖顺序返回用户硬删前必须清理的全部子表语句。
func purgeStatements(tenantID, userID string) [][2]any {
	return [][2]any{
		{"DELETE FROM role_delegations WHERE tenant_id = ? AND delegate_binding_id IN (SELECT id FROM role_bindings WHERE tenant_id = ? AND user_id = ?)",
			[]any{tenantID, tenantID, userID}},
		{"DELETE FROM platform_grants WHERE tenant_id = ? AND user_id = ?", []any{tenantID, userID}},
		{"DELETE FROM platform_accounts WHERE tenant_id = ? AND user_id = ?", []any{tenantID, userID}},
		{"DELETE FROM role_bindings WHERE tenant_id = ? AND user_id = ?", []any{tenantID, userID}},
		{"DELETE FROM user_orgs WHERE tenant_id = ? AND user_id = ?", []any{tenantID, userID}},
		{"DELETE FROM recovery_codes WHERE tenant_id = ? AND batch_id IN (SELECT id FROM recovery_batches WHERE tenant_id = ? AND user_id = ?)",
			[]any{tenantID, tenantID, userID}},
		{"DELETE FROM recovery_batches WHERE tenant_id = ? AND user_id = ?", []any{tenantID, userID}},
		{"DELETE FROM webauthn_credentials WHERE tenant_id = ? AND user_id = ?", []any{tenantID, userID}},
		{"DELETE FROM authenticators WHERE tenant_id = ? AND user_id = ?", []any{tenantID, userID}},
		{"DELETE FROM oauth_grants WHERE tenant_id = ? AND user_id = ?", []any{tenantID, userID}},
		{"DELETE FROM user_terms_acceptances WHERE tenant_id = ? AND user_id = ?", []any{tenantID, userID}},
		{"DELETE FROM password_history WHERE tenant_id = ? AND user_id = ?", []any{tenantID, userID}},
		{"DELETE FROM identities WHERE tenant_id = ? AND user_id = ?", []any{tenantID, userID}},
		{"DELETE FROM scim_group_members WHERE tenant_id = ? AND member_id = ? AND member_type = ?",
			[]any{tenantID, userID, "User"}},
		{"DELETE FROM scim_user_ext WHERE tenant_id = ? AND user_id = ?", []any{tenantID, userID}},
		// scim_tokens.user_id 外键为 ON DELETE SET NULL；若不在硬删 users 前删除，
		// 已删用户的 Token 会被置为 user_id=NULL 并在 SCIM 鉴权中被复活为全租户无主 Token。
		{"DELETE FROM scim_tokens WHERE tenant_id = ? AND user_id = ?", []any{tenantID, userID}},
	}
}

// parseGrantScopes 解析 oauth_grants.scopes（consent.GormStore 存为空格分隔字符串）。
func parseGrantScopes(raw string) []string {
	scopes := strings.Fields(raw)
	if len(scopes) == 0 {
		return []string{}
	}
	return scopes
}

// auditOutcome 只取元数据里的结果标签，不导出可能含业务细节的完整 metadata。
func auditOutcome(metadata string) string {
	var fields map[string]any
	if err := json.Unmarshal([]byte(metadata), &fields); err != nil {
		return ""
	}
	outcome, _ := fields["outcome"].(string)
	return outcome
}

var _ Store = (*GormStore)(nil)
