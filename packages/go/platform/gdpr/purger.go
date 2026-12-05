package gdpr

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Purger 拥有到期硬删的调度规则。它只依赖 Store，不要求会话撤销入口——
// 清理任务不会发起新的删除请求。生产与测试都通过 RunOnce 验证同一逻辑。
type Purger struct {
	store    Store
	interval time.Duration
	batch    int
}

func NewPurger(store Store, interval time.Duration, batch int) (*Purger, error) {
	if store == nil {
		return nil, fmt.Errorf("gdpr: purger store is required")
	}
	if interval <= 0 {
		return nil, fmt.Errorf("gdpr: purge interval must be positive")
	}
	if batch <= 0 {
		return nil, fmt.Errorf("gdpr: purge batch must be positive")
	}
	return &Purger{store: store, interval: interval, batch: batch}, nil
}

// RunOnce 执行一次到期清理并返回本次处理数。
func (p *Purger) RunOnce(ctx context.Context) (int, error) {
	requests, err := p.store.Due(ctx, time.Now().UTC(), p.batch)
	if err != nil {
		return 0, err
	}
	purged := 0
	for _, request := range requests {
		if err := p.store.Purge(ctx, request); err != nil {
			if errors.Is(err, ErrAlreadyPurged) {
				continue
			}
			return purged, err
		}
		purged++
	}
	return purged, nil
}

// Run 按固定间隔执行清理，并把每次结果交给调用方记录。回调不是可选降级：
// 调用方必须提供它，错误不会被静默吞掉。
func (p *Purger) Run(ctx context.Context, report func(int, error)) error {
	if report == nil {
		return fmt.Errorf("gdpr: purge report callback is required")
	}
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			count, err := p.RunOnce(ctx)
			report(count, err)
		}
	}
}
