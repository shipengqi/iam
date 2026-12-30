package repository

import (
	"context"
	"encoding/json"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AppPermissionRepository 是应用权限点目录的仓储。
//
// Apply 是唯一写入入口：它必须原子地完成「新清单落地 + 消失的权限点置为
// deprecated」，否则应用删掉的权限点会继续留在目录里被授权。
type AppPermissionRepository interface {
	List(ctx context.Context, appID string) ([]domain.AppPermissionPoint, error)
	// Current 返回当前生效清单的 hash 与代次；没有权限点时 hash 为空、version 为 0。
	Current(ctx context.Context, appID string) (hash string, version int64, err error)
	// Apply 落地一次全量替换，并写审计事件（manifest_hash + 增删集合）。
	// 代次核对在写入事务内完成：ExpectedVersion 已过期时返回 ErrVersionConflict，
	// 调用方必须重读现状再决定，不能把按旧目录算出的结果写进存储。
	Apply(ctx context.Context, in AppPermissionApply) error
}

// AppPermissionApply 是一次全量替换的落库请求。两个代次字段必须相邻命名，
// 避免把「读到的代次」和「要写入的代次」写反。
type AppPermissionApply struct {
	AppID           string
	ManifestHash    string
	ExpectedVersion int64
	Version         int64
	Points          []domain.AppPermissionPoint
	Audit           AuditFact
}

// AuditFact 是仓储写审计事件时需要的最小事实集。
// 它不暴露 uow 的类型，避免服务层依赖事务实现。
type AuditFact struct {
	Action   string
	Resource string
	Details  map[string]any
}

type GormAppPermissionRepository struct{ store *db.Store }

func NewGormAppPermissionRepository(store *db.Store) *GormAppPermissionRepository {
	return &GormAppPermissionRepository{store: store}
}

func (r *GormAppPermissionRepository) scoped(ctx context.Context) (*gorm.DB, error) {
	return db.QueryTenant(ctx, r.store)
}

func (r *GormAppPermissionRepository) List(ctx context.Context, appID string) ([]domain.AppPermissionPoint, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var rows []domain.AppPermissionPoint
	if err := s.Where("app_id = ?", appID).Order("code ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

func (r *GormAppPermissionRepository) Current(ctx context.Context, appID string) (string, int64, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return "", 0, err
	}
	var row domain.AppPermissionPoint
	if err := s.Where("app_id = ?", appID).Order("version DESC").Limit(1).Find(&row).Error; err != nil {
		return "", 0, err
	}
	return row.ManifestHash, row.Version, nil
}

// Apply 在租户串行事务内完成一次全量替换。
//
// 权限点目录不是授权策略本身（授权仍只由角色绑定决定），因此不递增
// policy_version，只写一条原生审计事实：审计是这里唯一需要对外留痕的副作用。
// 读取当前代次也在这里：Request.Serialize 保留租户权威行锁，事务内读到的版本
// 在提交前不会被其他写入改变，因此「按哪一代算出的清单」与「落到哪一代」始终一致。
func (r *GormAppPermissionRepository) Apply(ctx context.Context, in AppPermissionApply) error {
	now := time.Now().UTC()
	_, err := uow.New(r.store).Execute(ctx, uow.Request{
		Action:    in.Audit.Action,
		Affected:  []string{in.AppID},
		Serialize: true,
		Audit: &uow.AuditFact{
			Resource: in.Audit.Resource, Outcome: "success", Details: in.Audit.Details,
		},
	}, func(txctx context.Context) (json.RawMessage, error) {
		s, err := r.scoped(txctx)
		if err != nil {
			return nil, err
		}
		var current domain.AppPermissionPoint
		if err := s.Where("app_id = ?", in.AppID).Order("version DESC").Limit(1).Find(&current).Error; err != nil {
			return nil, err
		}
		if current.Version != in.ExpectedVersion {
			return nil, ErrVersionConflict
		}
		appID, hash, version, points := in.AppID, in.ManifestHash, in.Version, in.Points
		if len(points) > 0 {
			rows := make([]domain.AppPermissionPoint, 0, len(points))
			for _, point := range points {
				point.TenantID = tenantOf(txctx, point.TenantID)
				point.AppID = appID
				point.ManifestHash = hash
				point.Version = version
				point.UpdatedAt = now
				if point.CreatedAt.IsZero() {
					point.CreatedAt = now
				}
				rows = append(rows, point)
			}
			// 同一 (tenant, app, code) 已存在时更新内容与状态：重新出现在清单里的
			// deprecated 点会被复活为 active，这正是全量替换的语义。
			if err := s.Clauses(clause.OnConflict{
				Columns: []clause.Column{{Name: "tenant_id"}, {Name: "app_id"}, {Name: "code"}},
				DoUpdates: clause.AssignmentColumns([]string{
					"name", "description", "risk_level", "status", "manifest_hash", "version", "updated_at",
				}),
			}).Create(&rows).Error; err != nil {
				return nil, err
			}
		}
		codes := make([]string, 0, len(points))
		for _, point := range points {
			codes = append(codes, point.Code)
		}
		// 清单里消失的权限点软删除：不物理删除，因为历史授权可能仍引用它；
		// 但立即从 active 集合消失，新签发不会再包含它。
		q := s.Model(&domain.AppPermissionPoint{}).Where("app_id = ? AND status = ?", appID, "active")
		if len(codes) > 0 {
			q = q.Where("code NOT IN ?", codes)
		}
		if err := q.Updates(map[string]any{
			"status": "deprecated", "manifest_hash": hash, "version": version, "updated_at": now,
		}).Error; err != nil {
			return nil, err
		}
		return nil, nil
	})
	return err
}

// tenantOf 让仓储即使被错误传参也不会写错租户：上下文是唯一权威。
func tenantOf(ctx context.Context, fallback string) string {
	if tid, err := db.ResolveTenant(ctx); err == nil && tid != "" {
		return tid
	}
	return fallback
}

var _ AppPermissionRepository = (*GormAppPermissionRepository)(nil)
