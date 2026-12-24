package domainverify

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

const (
	statusVerified  = "verified"
	statusExpired   = "expired"
	statusSuspended = "suspended"
)

// SweepStore 是跨租户域名生命周期复验任务的存储 seam。
// Due 与 Advance 走显式 db.System 跨租户查询；MarkVerified 按每行的 TenantID 绑定租户写入。
type SweepStore interface {
	Due(ctx context.Context, now time.Time, limit int) ([]domain.AppVerifiedDomain, error)
	Advance(ctx context.Context, now time.Time) error
	MarkVerified(ctx context.Context, row domain.AppVerifiedDomain, verifiedAt, expiresAt time.Time) error
}

// GormSweepStore 是 SweepStore 的 GORM 生产适配器，与 gdpr.GormStore 遵循同一系统豁免约定。
type GormSweepStore struct {
	store *db.Store
}

func NewGormSweepStore(store *db.Store) *GormSweepStore {
	if store == nil {
		panic("domainverify: db store required")
	}
	return &GormSweepStore{store: store}
}

func (s *GormSweepStore) systemQuery(ctx context.Context) (*db.Store, db.QuerySpec, error) {
	spec, err := db.System("app domain lifecycle sweep")
	if err != nil {
		return nil, db.QuerySpec{}, err
	}
	return s.store, spec, nil
}

func (s *GormSweepStore) Due(ctx context.Context, now time.Time, limit int) ([]domain.AppVerifiedDomain, error) {
	store, spec, err := s.systemQuery(ctx)
	if err != nil {
		return nil, err
	}
	q, err := store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 64
	}
	var rows []domain.AppVerifiedDomain
	err = q.Where("status IN ? AND expires_at IS NOT NULL AND expires_at <= ?",
		[]string{statusVerified, statusExpired}, now).
		Order("expires_at ASC").Limit(limit).Find(&rows).Error
	return rows, err
}

func (s *GormSweepStore) Advance(ctx context.Context, now time.Time) error {
	store, spec, err := s.systemQuery(ctx)
	if err != nil {
		return err
	}
	q, err := store.Query(ctx, spec)
	if err != nil {
		return err
	}
	if err := q.Model(&domain.AppVerifiedDomain{}).
		Where("status = ? AND expires_at IS NOT NULL AND expires_at <= ?", statusVerified, now).
		Updates(map[string]any{"status": statusExpired, "updated_at": now}).Error; err != nil {
		return err
	}
	graceCutoff := now.Add(-GracePeriod)
	return q.Model(&domain.AppVerifiedDomain{}).
		Where("status = ? AND expires_at IS NOT NULL AND expires_at <= ?", statusExpired, graceCutoff).
		Updates(map[string]any{"status": statusSuspended, "updated_at": now}).Error
}

func (s *GormSweepStore) MarkVerified(ctx context.Context, row domain.AppVerifiedDomain, verifiedAt, expiresAt time.Time) error {
	bound, err := db.BindTenant(ctx, row.TenantID)
	if err != nil {
		return err
	}
	q, err := db.QueryTenant(bound, s.store)
	if err != nil {
		return err
	}
	return q.Model(&domain.AppVerifiedDomain{}).
		Where("app_id = ? AND domain = ?", row.AppID, row.Domain).
		Updates(map[string]any{
			"status":      statusVerified,
			"verified_at": verifiedAt,
			"expires_at":  expiresAt,
			"updated_at":  verifiedAt,
		}).Error
}

var _ SweepStore = (*GormSweepStore)(nil)

// Sweeper 拥有跨租户域名到期推进与周期复验的唯一调度逻辑，运行在 worker 进程内。
type Sweeper struct {
	store    SweepStore
	fetcher  Fetcher
	interval time.Duration
	batch    int
	now      func() time.Time
}

func NewSweeper(store SweepStore, fetcher Fetcher, interval time.Duration, batch int) (*Sweeper, error) {
	if store == nil {
		return nil, fmt.Errorf("domainverify: sweep store is required")
	}
	if fetcher == nil {
		return nil, fmt.Errorf("domainverify: fetcher is required")
	}
	if interval <= 0 {
		return nil, fmt.Errorf("domainverify: sweep interval must be positive")
	}
	if batch <= 0 {
		return nil, fmt.Errorf("domainverify: sweep batch must be positive")
	}
	return &Sweeper{
		store: store, fetcher: fetcher, interval: interval, batch: batch,
		now: func() time.Time { return time.Now().UTC() },
	}, nil
}

// RunOnce 执行一次跨租户状态推进与到期复验，返回本次复验续期成功的域名数。
func (s *Sweeper) RunOnce(ctx context.Context) (int, error) {
	now := s.now().UTC()
	due, err := s.store.Due(ctx, now, s.batch)
	if err != nil {
		return 0, err
	}
	if err := s.store.Advance(ctx, now); err != nil {
		return 0, err
	}
	reverified := 0
	for _, row := range due {
		if row.TenantID == "" {
			continue
		}
		rowCtx, cancel := context.WithTimeout(domain.WithTenant(ctx, row.TenantID), 10*time.Second)
		doc, fetchErr := s.fetcher.Fetch(rowCtx, row.Domain)
		if fetchErr == nil {
			fetchErr = ValidateChallenge(doc, row.Domain, row.Challenge)
		}
		if fetchErr != nil {
			cancel()
			slog.Warn("domain lifecycle reverification failed",
				"tenant_id", row.TenantID, "app_id", row.AppID, "domain", row.Domain, "error", fetchErr)
			continue
		}
		if err := s.store.MarkVerified(rowCtx, row, now, now.Add(ValidityPeriod)); err != nil {
			cancel()
			slog.Warn("domain lifecycle renew save failed",
				"tenant_id", row.TenantID, "app_id", row.AppID, "domain", row.Domain, "error", err)
			continue
		}
		cancel()
		reverified++
	}
	return reverified, nil
}

// Run 按固定间隔执行跨租户复验，并将结果交给调用方日志回调。
func (s *Sweeper) Run(ctx context.Context, report func(int, error)) error {
	if report == nil {
		return fmt.Errorf("domainverify: sweep report callback is required")
	}
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			count, err := s.RunOnce(ctx)
			report(count, err)
		}
	}
}
