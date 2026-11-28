package repository

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// ErrTenantRequired 表示聚合查询缺少租户上下文。
var ErrTenantRequired = errors.New("repository: tenant id is required")

// AnalyticsRepository 提供租户运营数据的只读聚合。
type AnalyticsRepository interface {
	Overview(ctx context.Context, tenantID string, days int) (*domain.AnalyticsOverview, error)
}

type GormAnalyticsRepository struct {
	store *db.Store
}

func NewGormAnalyticsRepository(store *db.Store) *GormAnalyticsRepository {
	return &GormAnalyticsRepository{store: store}
}

var _ AnalyticsRepository = (*GormAnalyticsRepository)(nil)

// scoped 每次返回全新的带租户条件句柄，避免复用同一 *gorm.DB 导致 WHERE 条件串联。
func (r *GormAnalyticsRepository) scoped(ctx context.Context, tenantID string) (*gorm.DB, error) {
	return r.store.Scoped(domain.WithTenant(ctx, tenantID))
}

func (r *GormAnalyticsRepository) Overview(ctx context.Context, tenantID string, days int) (*domain.AnalyticsOverview, error) {
	if tenantID == "" {
		return nil, ErrTenantRequired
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
		s, err := r.scoped(ctx, tenantID)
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

	s, err := r.scoped(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var passkeyUsers []string
	if err := s.Model(&domain.WebAuthnCredential{}).Distinct().Pluck("user_id", &passkeyUsers).Error; err != nil {
		return nil, err
	}
	overview.Users.PasskeyUsers = int64(len(passkeyUsers))

	s, err = r.scoped(ctx, tenantID)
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

	s, err = r.scoped(ctx, tenantID)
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
