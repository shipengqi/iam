package policysnapshot

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"gorm.io/gorm"
)

// VersionSource 提供租户列表与 DB 中的 policy_version。
// 由 GormVersionSource 实现；测试可用内存替身。
type VersionSource interface {
	ListTenants(ctx context.Context) ([]string, error)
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

func (g *GormVersionSource) LoadVersion(ctx context.Context, tenantID string) (int64, error) {
	h, err := g.handle(ctx)
	if err != nil {
		return 0, err
	}
	var version int64
	if err := h.Model(&domain.Tenant{}).Where("id = ? AND deleted_at IS NULL", tenantID).
		Pluck("policy_version", &version).Error; err != nil {
		return 0, err
	}
	return version, nil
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

// RecordLoaded 在 WarmUp 成功后记录基线版本；后续对账只比对已记录的租户。
func (r *Reconciler) RecordLoaded(ctx context.Context, tenantIDs []string) error {
	for _, tenantID := range tenantIDs {
		v, err := r.source.LoadVersion(ctx, tenantID)
		if err != nil {
			return err
		}
		r.mu.Lock()
		r.versions[tenantID] = v
		r.mu.Unlock()
	}
	return nil
}

// ReconcileOnce 执行一次对账：DB version 与本地记录不一致即失效并重载。
// 返回发生重载的租户数。
func (r *Reconciler) ReconcileOnce(ctx context.Context) (int, error) {
	r.mu.Lock()
	watched := make([]string, 0, len(r.versions))
	for tenantID := range r.versions {
		watched = append(watched, tenantID)
	}
	r.mu.Unlock()

	reloaded := 0
	for _, tenantID := range watched {
		dbVersion, err := r.source.LoadVersion(ctx, tenantID)
		if err != nil {
			return reloaded, err
		}
		r.mu.Lock()
		known, ok := r.versions[tenantID]
		r.mu.Unlock()
		if !ok || dbVersion == known {
			continue
		}
		// 版本落后：失效 + 显式重载，成功后更新基线。
		r.snapshot.Invalidate(tenantID)
		if err := r.snapshot.EnsureLoaded(ctx, tenantID); err != nil {
			return reloaded, err
		}
		r.mu.Lock()
		r.versions[tenantID] = dbVersion
		r.mu.Unlock()
		reloaded++
		slog.Info("policy snapshot reconciled", "tenant", tenantID, "version", dbVersion)
	}
	return reloaded, nil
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
		return err
	}
	// 重载成功后，基线取本地 DB 的真实版本（消息版本可能滞后）。
	dbVersion, err := r.source.LoadVersion(ctx, ev.TenantID)
	if err != nil {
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
