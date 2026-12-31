package deliveryledger

import (
	"context"
	"github.com/iam-platform/iam/packages/go/platform/mq"
)

// DeliverySink 是持久化投递台账的窄接口。生产装配使用 *DeliveryStore，
// 单测可以用内存 fake 验证回执身份与计划顺序。
type DeliverySink interface {
	Plan(ctx context.Context, event mq.Event, targets []DeliveryTarget) ([]DeliveryRecord, error)
	Mark(ctx context.Context, record DeliveryRecord, status string, deliveryErr error) error
	Pending(ctx context.Context, tenantID, eventID string) (int64, error)
}
