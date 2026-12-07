package service

import (
	"context"
	"sort"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// 待办类别的稳定 code：客户端按它派生文案与跳转，不解析自由文本。
const (
	PendingKindDeletionRequests          = "deletion_requests"
	PendingKindUnconfirmedAuthenticators = "unconfirmed_authenticators"
)

// PendingItem 是一类待办的聚合事实，不携带用户 ID / IP 等明细。
// 类型放在 service 而非 domain：它是管理台概览的聚合视图，没有跨服务语义。
type PendingItem struct {
	Kind       string    `json:"kind"`
	Count      int64     `json:"count"`
	EarliestAt time.Time `json:"earliest_at"`
}

// PendingService 把「哪些事在等管理员」收进一个只读接口。
// 词表、零值过滤、排序、租户校验与失败策略都在这里；调用方只需 List(ctx)。
type PendingService struct {
	repo repository.PendingRepository
}

func NewPendingService(repo repository.PendingRepository) *PendingService {
	return &PendingService{repo: repo}
}

// List 返回当前租户所有非空待办，按最早一条升序（越早越靠前），同一时刻按 kind 稳定排序。
// 无待办返回空切片而非 nil，使 wire 稳定产出 items: []。
// 任一计数失败都向上抛：部分结果不能冒充完整待办清单。
func (s *PendingService) List(ctx context.Context) ([]PendingItem, error) {
	if _, err := db.ResolveTenant(ctx); err != nil {
		return nil, response.NewAPIError(response.CodeTenantMissing, "tenant context is required", nil)
	}
	if s == nil || s.repo == nil {
		return nil, response.NewAPIError(response.CodeInternal, "pending repository not configured", nil)
	}

	facts := []struct {
		kind string
		load func(context.Context) (repository.PendingCount, error)
	}{
		{PendingKindDeletionRequests, s.repo.CountDeletionRequests},
		{PendingKindUnconfirmedAuthenticators, s.repo.CountUnconfirmedAuthenticators},
	}
	items := make([]PendingItem, 0, len(facts))
	for _, fact := range facts {
		count, err := fact.load(ctx)
		if err != nil {
			return nil, err
		}
		if count.Count <= 0 {
			continue
		}
		// 有任何待办行却拿不到时刻，说明事实不完整；不能编一个时刻让前端显示。
		if count.EarliestAt.IsZero() {
			return nil, response.NewAPIError(response.CodeInternal, "pending fact missing earliest instant", nil)
		}
		items = append(items, PendingItem{
			Kind: fact.kind, Count: count.Count, EarliestAt: count.EarliestAt.UTC(),
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if !items[i].EarliestAt.Equal(items[j].EarliestAt) {
			return items[i].EarliestAt.Before(items[j].EarliestAt)
		}
		return items[i].Kind < items[j].Kind
	})
	return items, nil
}
