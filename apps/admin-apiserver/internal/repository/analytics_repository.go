package repository

import (
	"context"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// AnalyticsRepository 提供租户运营数据的只读聚合。
// 租户只来自 ctx，方法不接收 tenantID，避免调用方覆盖已认证上下文。
type AnalyticsRepository interface {
	Overview(ctx context.Context, days int) (*domain.AnalyticsOverview, error)
}

type GormAnalyticsRepository struct {
	store *db.Store
}

func NewGormAnalyticsRepository(store *db.Store) *GormAnalyticsRepository {
	return &GormAnalyticsRepository{store: store}
}

var _ AnalyticsRepository = (*GormAnalyticsRepository)(nil)

// scoped 返回带租户条件的句柄；Store 保证其链式调用各自隔离，可安全复用。
func (r *GormAnalyticsRepository) scoped(ctx context.Context) (*gorm.DB, error) {
	return db.QueryTenant(ctx, r.store)
}

func (r *GormAnalyticsRepository) Overview(ctx context.Context, days int) (*domain.AnalyticsOverview, error) {
	// 聚合结果需要回填租户；只从 ctx 解析，系统调用（空租户）同样 fail-closed。
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	if tenantID == "" {
		return nil, db.ErrTenantContextMissing
	}
	if days <= 0 || days > 90 {
		days = 7
	}
	overview := &domain.AnalyticsOverview{
		TenantID: tenantID, WindowDays: days, GeneratedAt: time.Now().UTC(),
		Identity: domain.AnalyticsIdentityStats{ByProvider: map[string]int64{}},
		Trends:   []domain.AnalyticsDailyPoint{},
	}

	count := func(model any, conds ...any) (int64, error) {
		s, err := r.scoped(ctx)
		if err != nil {
			return 0, err
		}
		var total int64
		query := s.Model(model)
		if len(conds) > 0 {
			query = query.Where(conds[0], conds[1:]...)
		}
		err = query.Count(&total).Error
		return total, err
	}

	total, err := count(&domain.User{})
	if err != nil {
		return nil, err
	}
	active, err := count(&domain.User{}, "status = ?", "active")
	if err != nil {
		return nil, err
	}
	mfa, err := count(&domain.User{}, "mfa_enabled = ?", true)
	if err != nil {
		return nil, err
	}
	tokens, err := count(&domain.SCIMToken{}, "revoked_at IS NULL")
	if err != nil {
		return nil, err
	}
	overview.Users.Total, overview.Users.Active, overview.Users.MFAEnabled = total, active, mfa
	overview.Identity.SCIMTokensActive = tokens

	passkeyUsers, err := r.passkeyUserCount(ctx)
	if err != nil {
		return nil, err
	}
	overview.Users.PasskeyUsers = passkeyUsers

	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var identityRows []struct {
		Provider string
		Count    int64
	}
	if err := s.Model(&domain.Identity{}).
		Select("provider, count(*) as count").Group("provider").Scan(&identityRows).Error; err != nil {
		return nil, err
	}
	for _, row := range identityRows {
		overview.Identity.ByProvider[row.Provider] = row.Count
	}

	auditSQL, err := analyticsAuditSQLFor(s.Dialector.Name())
	if err != nil {
		return nil, err
	}
	since := time.Now().UTC().AddDate(0, 0, -days)
	if err := aggregateAuditOverview(s, auditSQL, since, overview); err != nil {
		return nil, err
	}
	return overview, nil
}

// analyticsAuditSQL 封装审计聚合中随数据库方言变化的表达式。
// 统计在 SQL 侧按时间桶与动作完成，不再把窗口内的审计行全量读入 Go 内存，
// 也不设置行数上限，避免窗口超过 10,000 条时只统计最旧的一段。
type analyticsAuditSQL struct {
	dateBucket  string
	outcomeExpr string
	loginExpr   string
}

func analyticsAuditSQLFor(driver string) (analyticsAuditSQL, error) {
	switch driver {
	case "postgres":
		return analyticsAuditSQL{
			dateBucket:  "TO_CHAR(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD')",
			outcomeExpr: "LOWER(CASE WHEN jsonb_typeof(metadata->'outcome') = 'string' THEN metadata->>'outcome' ELSE '' END)",
			loginExpr:   "(action LIKE 'login%' OR action LIKE '%.login%')",
		}, nil
	case "mysql":
		// DATETIME 无时区，连接按 UTC 写入/读取；直接按存储值分桶即 UTC 日期。
		// CAST(... AS BINARY) 保持与 Go 字符串匹配一致的区分大小写语义。
		return analyticsAuditSQL{
			dateBucket:  "DATE_FORMAT(created_at, '%Y-%m-%d')",
			outcomeExpr: "LOWER(CASE WHEN JSON_TYPE(JSON_EXTRACT(metadata, '$.outcome')) = 'STRING' THEN JSON_UNQUOTE(JSON_EXTRACT(metadata, '$.outcome')) ELSE '' END)",
			loginExpr:   "(CAST(action AS BINARY) LIKE 'login%' OR CAST(action AS BINARY) LIKE '%.login%')",
		}, nil
	default:
		return analyticsAuditSQL{}, fmt.Errorf("analytics: unsupported database dialect %q", driver)
	}
}

type analyticsDailyRow struct {
	Date              string
	Events            int64
	SuccessCount      int64
	FailureCount      int64
	LoginSuccessCount int64
	LoginFailureCount int64
}

type analyticsActionRow struct {
	Action     string
	EventCount int64
}

func aggregateAuditOverview(s *gorm.DB, sql analyticsAuditSQL, since time.Time, overview *domain.AnalyticsOverview) error {
	successCond := sql.outcomeExpr + " = 'success'"
	failureCond := sql.outcomeExpr + " = 'failure'"
	loginSuccessCond := sql.loginExpr + " AND " + successCond
	loginFailureCond := sql.loginExpr + " AND " + failureCond
	selectDaily := sql.dateBucket + " AS date, COUNT(*) AS events, " +
		"COUNT(CASE WHEN " + successCond + " THEN 1 END) AS success_count, " +
		"COUNT(CASE WHEN " + failureCond + " THEN 1 END) AS failure_count, " +
		"COUNT(CASE WHEN " + loginSuccessCond + " THEN 1 END) AS login_success_count, " +
		"COUNT(CASE WHEN " + loginFailureCond + " THEN 1 END) AS login_failure_count"
	var daily []analyticsDailyRow
	if err := s.Model(&domain.AuditLog{}).
		Select(selectDaily).
		Where("created_at >= ?", since).
		Group(sql.dateBucket).
		Order(sql.dateBucket + " ASC").
		Find(&daily).Error; err != nil {
		return err
	}
	for _, row := range daily {
		overview.Audit.Total += row.Events
		overview.Audit.Success += row.SuccessCount
		overview.Audit.Failure += row.FailureCount
		overview.Audit.LoginSuccess += row.LoginSuccessCount
		overview.Audit.LoginFailure += row.LoginFailureCount
		overview.Trends = append(overview.Trends, domain.AnalyticsDailyPoint{
			Date:     row.Date,
			Events:   row.Events,
			Logins:   row.LoginSuccessCount,
			Failures: row.FailureCount,
		})
	}

	var actions []analyticsActionRow
	if err := s.Model(&domain.AuditLog{}).
		Select("action, COUNT(*) AS event_count").
		Where("created_at >= ?", since).
		Group("action").
		Order("event_count DESC, action ASC").
		Limit(10).
		Find(&actions).Error; err != nil {
		return err
	}
	for _, row := range actions {
		overview.TopActions = append(overview.TopActions, domain.AnalyticsActionCount{
			Action: row.Action,
			Count:  row.EventCount,
		})
	}
	return nil
}

// passkeyUserCount 在 SQL 里完成去重计数。Pluck 会把每个 passkey 的 user_id
// 读进 Go 内存再取 len，凭据数量随租户规模线性增长（ADMIN-23）。
func (r *GormAnalyticsRepository) passkeyUserCount(ctx context.Context) (int64, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return 0, err
	}
	var users int64
	if err := s.Model(&domain.WebAuthnCredential{}).Distinct("user_id").Count(&users).Error; err != nil {
		return 0, err
	}
	return users, nil
}
