package selfservice

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/federation"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/outbox"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/uow"
)

// Mutation 描述一次自助凭据写操作的持久审计事实与可选异步通知。
type Mutation struct {
	TenantID     string
	UserID       string
	Action       string
	Resource     string
	Details      map[string]any
	Notification *mq.Event
}

// Transactions 在同一原子边界内提交凭据变更、持久审计事实与可选通知（ADR-0011）。
// 生产适配器由 uow.Execute 支撑；测试适配器可使用内存记录。
type Transactions interface {
	Run(ctx context.Context, m Mutation, fn func(txctx context.Context) error) error
}

// GormTransactions 使用 db.Store.Within + uow.Execute 把业务写入、audit.logged 与通知同事务提交。
type GormTransactions struct {
	store *db.Store
}

func NewGormTransactions(store *db.Store) *GormTransactions {
	if store == nil {
		panic("selfservice: db store required")
	}
	return &GormTransactions{store: store}
}

func (t *GormTransactions) Run(ctx context.Context, m Mutation, fn func(txctx context.Context) error) error {
	bound, err := db.BindTenant(ctx, m.TenantID)
	if err != nil {
		return err
	}
	actorCtx := domain.WithIdentityTenant(domain.WithUser(bound, m.UserID), m.TenantID)
	req := uow.Request{
		Action:   m.Action,
		Affected: []string{m.UserID},
		Audit: &uow.AuditFact{
			Resource: m.Resource,
			Outcome:  "success",
			Details:  m.Details,
		},
	}
	err = t.store.Within(actorCtx, nil, func(txctx context.Context) error {
		_, err := uow.New(t.store).Execute(txctx, req, func(txctx context.Context) (json.RawMessage, error) {
			if err := fn(txctx); err != nil {
				return nil, err
			}
			if m.Notification != nil {
				if err := outbox.NewWriter(t.store).Publish(txctx, "notification", *m.Notification); err != nil {
					return nil, err
				}
			}
			return nil, nil
		})
		return err
	})
	if err == nil {
		return nil
	}
	var api *response.APIError
	if errors.As(err, &api) {
		return api
	}
	return response.NewAPIError(response.CodeStateUnavailable, "credential mutation temporarily unavailable", nil)
}

// Publisher 是内存事务适配器投递通知的可选接口。
type Publisher interface {
	Publish(ctx context.Context, topic string, event mq.Event) error
}

// MemoryTransactions 是供纯内存测试使用的 Transactions 适配器，保留审计失败即失败的语义。
type MemoryTransactions struct {
	auditor   *notify.Auditor
	publisher Publisher
	Events    []notify.AuditEvent
	Notes     []mq.Event
	FailAudit error
}

func NewMemoryTransactions(auditor *notify.Auditor, publisher Publisher) *MemoryTransactions {
	return &MemoryTransactions{auditor: auditor, publisher: publisher}
}

func (t *MemoryTransactions) Run(ctx context.Context, m Mutation, fn func(txctx context.Context) error) error {
	if t.FailAudit != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "audit write failed", nil)
	}
	if err := fn(ctx); err != nil {
		return err
	}
	ev := notify.AuditEvent{
		ID: newID("aud"), TenantID: m.TenantID, ActorID: m.UserID,
		Action: m.Action, Resource: m.Resource, Outcome: "success", Details: m.Details,
	}
	if t.auditor != nil {
		if err := t.auditor.Record(ctx, ev); err != nil {
			return response.NewAPIError(response.CodeStateUnavailable, "audit write failed", nil)
		}
	}
	t.Events = append(t.Events, ev)
	if m.Notification != nil {
		if t.publisher != nil {
			if err := t.publisher.Publish(ctx, "notification", *m.Notification); err != nil {
				return response.NewAPIError(response.CodeStateUnavailable, "notification queue failed", nil)
			}
		}
		t.Notes = append(t.Notes, *m.Notification)
	}
	return nil
}

// GormIdentityPresence 查询账号在当前租户下是否仍持有有效的联邦身份绑定。
type GormIdentityPresence struct {
	store *db.Store
}

func NewGormIdentityPresence(store *db.Store) *GormIdentityPresence {
	if store == nil {
		panic("selfservice: db store required")
	}
	return &GormIdentityPresence{store: store}
}

func (g *GormIdentityPresence) HasActiveIdentity(ctx context.Context, tenantID, userID string) (bool, error) {
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return false, err
	}
	q, err := db.QueryTenant(bound, g.store)
	if err != nil {
		return false, err
	}
	var count int64
	if err := q.Model(&domain.Identity{}).
		Where("user_id = ? AND status = ?", userID, federation.IdentityActive).
		Count(&count).Error; err != nil {
		return false, err
	}
	return count > 0, nil
}

// NoIdentities 表示账号没有外部联邦身份（供不涉及联邦的测试使用）。
type NoIdentities struct{}

func (NoIdentities) HasActiveIdentity(context.Context, string, string) (bool, error) {
	return false, nil
}

// LimiterBudget 把 ratelimit.Limiter 适配为高敏自助操作的按用户步进限流。
type LimiterBudget struct {
	limiter *ratelimit.Limiter
}

func NewLimiterBudget(limiter *ratelimit.Limiter) LimiterBudget {
	return LimiterBudget{limiter: limiter}
}

func (b LimiterBudget) Check(ctx context.Context, tenantID, userID string) error {
	if b.limiter == nil {
		return nil
	}
	ok, err := b.limiter.Allow(ctx, "mfa_step_up", tenantID+":user:"+userID)
	if err != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "rate limiter temporarily unavailable", nil)
	}
	if !ok {
		return response.NewAPIError(response.CodeTooManyRequests, "too many requests, please retry later", nil)
	}
	return nil
}
