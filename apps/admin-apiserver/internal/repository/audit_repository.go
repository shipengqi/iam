package repository

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// AuditFilter 是审计查询的过滤条件。租户永远来自可信上下文，不进入过滤器。
type AuditFilter struct {
	Actor     string
	ActorLike string
	Action    string
	Target    string
	From      time.Time
	To        time.Time
	Cursor    int64
	Limit     int
}

// GormAuditRepository 提供只读审计查询。所有入口强制租户作用域。
type GormAuditRepository struct {
	store *db.Store
}

func NewGormAuditRepository(store *db.Store) *GormAuditRepository {
	return &GormAuditRepository{store: store}
}

func (r *GormAuditRepository) scoped(ctx context.Context) (*gorm.DB, error) {
	return db.QueryTenant(ctx, r.store)
}

// escapeAuditLike 转义 LIKE 通配符，避免用户输入的 % / _ 变成模式匹配。
func escapeAuditLike(value string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(value)
}

func applyAuditFilter(q *gorm.DB, f AuditFilter) *gorm.DB {
	if f.Actor != "" {
		q = q.Where("actor_id = ?", f.Actor)
	}
	if f.ActorLike != "" {
		q = q.Where(`actor_id LIKE ? ESCAPE '\'`, "%"+escapeAuditLike(f.ActorLike)+"%")
	}
	if f.Action != "" {
		q = q.Where("action = ?", f.Action)
	}
	if f.Target != "" {
		q = q.Where("target = ?", f.Target)
	}
	if !f.From.IsZero() {
		q = q.Where("created_at >= ?", f.From.UTC())
	}
	if !f.To.IsZero() {
		q = q.Where("created_at <= ?", f.To.UTC())
	}
	return q
}

// AuditListLimitMax 是审计列表单页的硬上限，handler 与仓储共用同一阈值。
const AuditListLimitMax = 500

// List 按 id 游标分页，按 id 降序返回（最新在前）。cursor 为空表示从头开始。
func (r *GormAuditRepository) List(ctx context.Context, f AuditFilter) ([]domain.AuditLog, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	q := applyAuditFilter(s.Model(&domain.AuditLog{}), f)
	if f.Cursor > 0 {
		q = q.Where("id < ?", f.Cursor)
	}
	limit := f.Limit
	if limit <= 0 || limit > AuditListLimitMax {
		limit = 100
	}
	var rows []domain.AuditLog
	if err := q.Order("id DESC").Limit(limit).Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// exportLimit 是一次导出的硬上限，防止一次请求拉爆内存。
const AuditExportLimit = 10000

// Export 返回与 List 相同过滤条件的全部审计行（上限 AuditExportLimit）。
// 超限返回明确错误，由服务层映射为 400，不静默截断。
func (r *GormAuditRepository) Export(ctx context.Context, f AuditFilter) ([]domain.AuditLog, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	q := applyAuditFilter(s.Model(&domain.AuditLog{}), f)
	var count int64
	if err := q.Count(&count).Error; err != nil {
		return nil, err
	}
	if count > AuditExportLimit {
		return nil, fmt.Errorf("audit export exceeds %d rows, narrow the filter", AuditExportLimit)
	}
	var rows []domain.AuditLog
	if err := q.Order("id DESC").Limit(AuditExportLimit).Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// AuditCSV 把审计行渲染为稳定的 CSV。时间用 RFC3339 完整 instant。
func AuditCSV(rows []domain.AuditLog) string {
	var b strings.Builder
	b.WriteString("id,sequence,event_id,actor_id,actor_type,action,target,ip,user_agent,created_at,hash\n")
	for _, row := range rows {
		b.WriteString(fmt.Sprintf("%d,%d,%s,%s,%s,%s,%s,%s,%s,%s,%s\n",
			row.ID, row.Sequence, csvCell(row.EventID), csvCell(row.ActorID), csvCell(row.ActorType),
			csvCell(row.Action), csvCell(row.Target), csvCell(row.IP), csvCell(row.UserAgent),
			row.CreatedAt.UTC().Format(time.RFC3339Nano), csvCell(row.Hash)))
	}
	return b.String()
}

// csvCell 渲染单个 CSV 单元格。先中和可触发表格公式的前导字符（ADMIN-24），
// 再按 CSV 规则加引号，确保攻击者可控字段不会在导出后被执行。
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		s = "'" + s
	}
	if !strings.ContainsAny(s, ",\"\n\r") {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}
