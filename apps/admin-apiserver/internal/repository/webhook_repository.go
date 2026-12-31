package repository

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/deliveryledger"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
)

// WebhookStatus 是订阅状态常量。只有 active 会被 worker 投递。
const (
	WebhookStatusActive   = "active"
	WebhookStatusInactive = "inactive"
)

// GormWebhookRepository 提供租户级 webhook CRUD 与投递记录查询。
// 所有入口强制租户作用域；secret 以加密形态落库，读取列表永不返回明文。
type GormWebhookRepository struct {
	store *db.Store
}

func NewGormWebhookRepository(store *db.Store) *GormWebhookRepository {
	return &GormWebhookRepository{store: store}
}

func (r *GormWebhookRepository) scoped(ctx context.Context) (*gorm.DB, error) {
	return db.QueryTenant(ctx, r.store)
}

func (r *GormWebhookRepository) Create(ctx context.Context, hook *domain.Webhook) error {
	if hook.CreatedAt.IsZero() {
		hook.CreatedAt = time.Now().UTC()
	}
	return uow.New(r.store).Record(ctx, "webhook.create", []string{hook.ID}, func(txctx context.Context) error {
		s, err := r.scoped(txctx)
		if err != nil {
			return err
		}
		return duplicateError(s.Create(hook).Error)
	})
}

func (r *GormWebhookRepository) Get(ctx context.Context, id string) (*domain.Webhook, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var hook domain.Webhook
	if err := s.First(&hook, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &hook, nil
}

func (r *GormWebhookRepository) List(ctx context.Context) ([]domain.Webhook, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var rows []domain.Webhook
	if err := s.Order("created_at DESC").Limit(ListCap).Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// Update 用一条语句写入 URL/事件/状态与（可选）密钥。
// 密钥为空表示保持原值：轮换与状态更新因此不会出现「配置已改、密钥没改」
// 的中间态，也不需要第二条 UPDATE（ADMIN-19）。
func (r *GormWebhookRepository) Update(ctx context.Context, hook *domain.Webhook) error {
	updates := map[string]any{
		"url": hook.URL, "events": hook.Events, "status": hook.Status,
	}
	if strings.TrimSpace(hook.Secret) != "" {
		updates["secret"] = hook.Secret
	}
	return uow.New(r.store).Record(ctx, "webhook.update", []string{hook.ID}, func(txctx context.Context) error {
		s, err := r.scoped(txctx)
		if err != nil {
			return err
		}
		res := s.Model(&domain.Webhook{}).Where("id = ?", hook.ID).Updates(updates)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (r *GormWebhookRepository) Delete(ctx context.Context, id string) error {
	return uow.New(r.store).Record(ctx, "webhook.delete", []string{id}, func(txctx context.Context) error {
		s, err := r.scoped(txctx)
		if err != nil {
			return err
		}
		res := s.Where("id = ?", id).Delete(&domain.Webhook{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// DeliveryRecords 返回指定 webhook（target = hookID）的投递记录，按时间倒序。
// worker 写入 delivery_records 时 target 存订阅 ID（wh_*），target_key 存
// sha256("webhook|id|url")；管理端必须按 target 匹配才能查到真实投递记录。
func (r *GormWebhookRepository) DeliveryRecords(ctx context.Context, hookID string, limit int) ([]deliveryledger.DeliveryRecord, error) {
	return deliveryledger.NewDeliveryStore(r.store).WebhookRecords(ctx, hookID, limit)
}
