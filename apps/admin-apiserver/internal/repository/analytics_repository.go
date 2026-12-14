package repository

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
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

	s, err = r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	since := time.Now().UTC().AddDate(0, 0, -days)
	var logs []domain.AuditLog
	if err := s.Model(&domain.AuditLog{}).
		Where("created_at >= ?", since).Order("created_at ASC").Limit(10000).Find(&logs).Error; err != nil {
		return nil, err
	}
	trends := map[string]*domain.AnalyticsDailyPoint{}
	actions := map[string]int64{}
	for i := range logs {
		log := &logs[i]
		overview.Audit.Total++
		date := log.CreatedAt.UTC().Format("2006-01-02")
		point, ok := trends[date]
		if !ok {
			point = &domain.AnalyticsDailyPoint{Date: date}
			trends[date] = point
		}
		point.Events++
		actions[log.Action]++

		outcome := auditOutcome(log.Metadata)
		if outcome == "success" {
			overview.Audit.Success++
		} else if outcome == "failure" {
			overview.Audit.Failure++
			point.Failures++
		}
		if strings.HasPrefix(log.Action, "login") || strings.Contains(log.Action, ".login") {
			if outcome == "success" {
				overview.Audit.LoginSuccess++
				point.Logins++
			} else if outcome == "failure" {
				overview.Audit.LoginFailure++
			}
		}
	}
	dates := make([]string, 0, len(trends))
	for date := range trends {
		dates = append(dates, date)
	}
	sort.Strings(dates)
	for _, date := range dates {
		overview.Trends = append(overview.Trends, *trends[date])
	}
	for action, count := range actions {
		overview.TopActions = append(overview.TopActions, domain.AnalyticsActionCount{Action: action, Count: count})
	}
	sort.Slice(overview.TopActions, func(i, j int) bool {
		if overview.TopActions[i].Count != overview.TopActions[j].Count {
			return overview.TopActions[i].Count > overview.TopActions[j].Count
		}
		return overview.TopActions[i].Action < overview.TopActions[j].Action
	})
	if len(overview.TopActions) > 10 {
		overview.TopActions = overview.TopActions[:10]
	}
	return overview, nil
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

func auditOutcome(metadata string) string {
	if metadata == "" {
		return ""
	}
	var details map[string]any
	if err := json.Unmarshal([]byte(metadata), &details); err != nil {
		return ""
	}
	value, _ := details["outcome"].(string)
	return strings.ToLower(value)
}
