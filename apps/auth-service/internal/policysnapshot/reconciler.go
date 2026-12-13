package policysnapshot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"gorm.io/gorm"
)

// ErrTenantGone 表示租户行不存在或已被软删除：没有可对账的权威版本。
// 与「版本为 0 的现存租户」严格区分——后者是合法状态，前者必须停止对账
// 并清掉残留快照（AUTH-14）。
var ErrTenantGone = errors.New("policysnapshot: tenant missing or deleted")

// VersionSource 提供租户列表与 DB 中的 policy_version。
// 由 GormVersionSource 实现；测试可用内存替身。
type VersionSource interface {
	ListTenants(ctx context.Context) ([]string, error)
	// LoadVersion 返回现存租户的权威 policy_version；租户缺失或已软删除时
	// 必须返回 ErrTenantGone，不能折叠成 (0, nil)。
	LoadVersion(ctx context.Context, tenantID string) (int64, error)
}

// GormVersionSource 直接读 tenants 表（系统级视图，不受租户过滤）。
type GormVersionSource struct {
	store *db.Store
}

func NewGormVersionSource(store *db.Store) *GormVersionSource {
	return &GormVersionSource{store: store}
}

var _ VersionSource = (*GormVersionSource)(nil)

func (g *GormVersionSource) handle(ctx context.Context) (*gorm.DB, error) {
	spec, err := db.System("policy-reconcile")
	if err != nil {
		return nil, err
	}
	return g.store.Query(domain.WithSystemCall(ctx), spec)
}

func (g *GormVersionSource) ListTenants(ctx context.Context) ([]string, error) {
	h, err := g.handle(ctx)
	if err != nil {
		return nil, err
	}
	var ids []string
	if err := h.Model(&domain.Tenant{}).Where("deleted_at IS NULL").Pluck("id", &ids).Error; err != nil {
		return nil, err
	}
	return ids, nil
}

// LoadVersion 读单个租户的权威 policy_version。
// Unscoped 是必需的：软删除必须与本就不存在的租户区分开，而不是被
// Pluck 折叠成 version=0——后者会让对账陷入「版本跳变 → 重载失败」的死循环（AUTH-14）。
func (g *GormVersionSource) LoadVersion(ctx context.Context, tenantID string) (int64, error) {
	h, err := g.handle(ctx)
	if err != nil {
		return 0, err
	}
	var row domain.Tenant
	// 用 Find + RowsAffected 而不是 First：缺失租户是对账的常规结果，
	// 不能每轮都以 ERROR 级 "record not found" 刷日志。
	tx := h.Unscoped().Select("policy_version", "deleted_at").
		Where("id = ?", tenantID).Limit(1).Find(&row)
	if tx.Error != nil {
		return 0, tx.Error
	}
	if tx.RowsAffected == 0 || row.DeletedAt.Valid {
		return 0, ErrTenantGone
	}
	return row.PolicyVersion, nil
}

// Reconciler 按 DB policy_version 对账已缓存的策略快照：MQ 消息丢失时
// 在下一个对账周期（默认 5 分钟）恢复一致，与 30s TTL 形成两级兜底。
type Reconciler struct {
	snapshot *Snapshot
	source   VersionSource
	interval time.Duration
	mu       sync.Mutex
	versions map[string]int64 // 上次成功加载时的 DB version
}

func NewReconciler(snapshot *Snapshot, source VersionSource, interval time.Duration) *Reconciler {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	return &Reconciler{snapshot: snapshot, source: source, interval: interval, versions: map[string]int64{}}
}

// RecordLoaded 在 WarmUp 成功后记录基线版本；后续对账比对已记录的租户。
// 启动期被删除的租户没有可对账对象，跳过而不是让整个预热失败。
func (r *Reconciler) RecordLoaded(ctx context.Context, tenantIDs []string) error {
	for _, tenantID := range tenantIDs {
		v, err := r.source.LoadVersion(ctx, tenantID)
		if err != nil {
			if errors.Is(err, ErrTenantGone) {
				slog.Info("policy baseline skipped gone tenant", "tenant", tenantID)
				continue
			}
			return err
		}
		r.mu.Lock()
		r.versions[tenantID] = v
		r.mu.Unlock()
	}
	return nil
}

// forget 移除租户的对账基线；租户消失后不再对它发起版本查询。
func (r *Reconciler) forget(tenantID string) {
	r.mu.Lock()
	delete(r.versions, tenantID)
	r.mu.Unlock()
}

// watchedTenants 返回本轮对账的租户集合：本地基线 ∪ 快照已加载的租户。
// 后者覆盖启动后才创建、经请求路径首次加载、但 MQ 提示丢失的租户——
// 只比对本地基线会让这类租户永远不会被对账（AUTH-14）。
func (r *Reconciler) watchedTenants() []string {
	r.mu.Lock()
	seen := make(map[string]struct{}, len(r.versions))
	watched := make([]string, 0, len(r.versions))
	for tenantID := range r.versions {
		seen[tenantID] = struct{}{}
		watched = append(watched, tenantID)
	}
	r.mu.Unlock()
	for _, tenantID := range r.snapshot.LoadedTenants() {
		if tenantID == "" {
			continue
		}
		if _, ok := seen[tenantID]; ok {
			continue
		}
		seen[tenantID] = struct{}{}
		watched = append(watched, tenantID)
	}
	sort.Strings(watched)
	return watched
}

// ReconcileOnce 执行一次对账：DB version 与本地记录不一致即失效并重载。
// 单个租户失败只记录该租户的错误并继续，返回成功重载的租户数与合并错误；
// 一个租户的软删除或读失败不能中断其余所有租户的对账（AUTH-14）。
func (r *Reconciler) ReconcileOnce(ctx context.Context) (int, error) {
	watched := r.watchedTenants()

	reloaded := 0
	var errs []error
	for _, tenantID := range watched {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		n, err := r.reconcileTenant(ctx, tenantID)
		reloaded += n
		if err != nil {
			slog.Warn("policy reconcile tenant failed", "tenant", tenantID, "error", err)
			errs = append(errs, fmt.Errorf("reconcile tenant %s: %w", tenantID, err))
		}
	}
	return reloaded, errors.Join(errs...)
}

// reconcileTenant 对账单个租户：返回本轮重载次数（0 或 1）。
func (r *Reconciler) reconcileTenant(ctx context.Context, tenantID string) (int, error) {
	dbVersion, err := r.source.LoadVersion(ctx, tenantID)
	if err != nil {
		if errors.Is(err, ErrTenantGone) {
			// 租户已删除：停止对账并清掉残留快照，不影响其余租户。
			r.forget(tenantID)
			r.snapshot.Invalidate(tenantID)
			slog.Info("policy reconcile dropped gone tenant", "tenant", tenantID)
			return 0, nil
		}
		return 0, err
	}
	r.mu.Lock()
	known, ok := r.versions[tenantID]
	r.mu.Unlock()
	if ok && dbVersion == known {
		return 0, nil
	}
	// 版本落后，或基线未知（新纳入对账的租户）：失效 + 显式重载，
	// 成功后把 DB 版本记为基线。
	r.snapshot.Invalidate(tenantID)
	if err := r.snapshot.EnsureLoaded(ctx, tenantID); err != nil {
		return 0, err
	}
	r.mu.Lock()
	r.versions[tenantID] = dbVersion
	r.mu.Unlock()
	slog.Info("policy snapshot reconciled", "tenant", tenantID, "version", dbVersion)
	return 1, nil
}

// HandlePolicyEvent 处理 MQ policy.changed：按消息版本与本地基线比较，
// 本地已是更新版本则跳过重载（避免变更风暴下重复全量重载）；否则失效+重载。
// 消息无 version（旧版 payload）时保守重载。
func (r *Reconciler) HandlePolicyEvent(ctx context.Context, ev mq.Event) error {
	if ev.Type != mq.EventPolicyChanged || ev.TenantID == "" {
		return nil
	}
	var payload mq.PolicyChangedPayload
	msgVersion := int64(0)
	if len(ev.Payload) > 0 {
		if err := json.Unmarshal(ev.Payload, &payload); err != nil {
			return fmt.Errorf("policy event payload: %w", err)
		}
		msgVersion = payload.Version
	}
	r.mu.Lock()
	known, ok := r.versions[ev.TenantID]
	r.mu.Unlock()
	if ok && msgVersion > 0 && msgVersion <= known {
		// 本地已加载同等或更新版本（对账或更早消息已生效），跳过。
		return nil
	}
	r.snapshot.Invalidate(ev.TenantID)
	if err := r.snapshot.EnsureLoaded(ctx, ev.TenantID); err != nil {
		// 加载失败可能是租户已删除（无策略可载）而非瞬态故障：只有后者值得
		// 重投，前者必须丢弃基线，否则 MQ 会一直重试删除掉的租户。
		if _, verr := r.source.LoadVersion(ctx, ev.TenantID); errors.Is(verr, ErrTenantGone) {
			r.forget(ev.TenantID)
			return nil
		}
		return err
	}
	// 重载成功后，基线取本地 DB 的真实版本（消息版本可能滞后）。
	dbVersion, err := r.source.LoadVersion(ctx, ev.TenantID)
	if err != nil {
		if errors.Is(err, ErrTenantGone) {
			// 租户在变更风暴期间被删除：丢掉基线，不再重试。
			r.forget(ev.TenantID)
			return nil
		}
		return err
	}
	r.mu.Lock()
	r.versions[ev.TenantID] = dbVersion
	r.mu.Unlock()
	return nil
}

// Start 启动后台对账循环；返回的 stop 函数用于优雅关闭。
func (r *Reconciler) Start(ctx context.Context) func() {
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(r.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := r.ReconcileOnce(ctx); err != nil {
					slog.Warn("policy reconcile failed", "error", err)
				}
			}
		}
	}()
	return func() { <-done }
}
