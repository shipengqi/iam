package deliveryledger

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
)

// terminalDeliveryStatuses are delivery outcomes that will never be retried.
// Retryable statuses (retryableDeliveryStatuses) are never swept and also
// protect the original outbox event and consumer receipt they still depend on.
var terminalDeliveryStatuses = []string{DeliverySucceeded, DeliveryCancelled, DeliveryAbandoned}

// RetentionStore is the narrow persistence seam behind the retention sweeper.
// Each method deletes at most batch eligible rows from one table and returns
// how many were removed. Implementations must re-check the eligibility
// predicate in the DELETE so a row that changed state concurrently is kept.
type RetentionStore interface {
	SweepDeliveryRecords(ctx context.Context, cutoff time.Time, batch int) (int64, error)
	SweepOutboxEvents(ctx context.Context, cutoff time.Time, batch int) (int64, error)
	SweepConsumerReceipts(ctx context.Context, cutoff time.Time, batch int) (int64, error)
	SweepOperationRecords(ctx context.Context, cutoff time.Time, batch int) (int64, error)
}

// RetentionReport counts the rows removed by one SweepOnce pass.
type RetentionReport struct {
	DeliveryRecords  int64
	OutboxEvents     int64
	ConsumerReceipts int64
	OperationRecords int64
}

func (r RetentionReport) Total() int64 {
	return r.DeliveryRecords + r.OutboxEvents + r.ConsumerReceipts + r.OperationRecords
}

// RetentionSweeper removes terminal operational rows after the configured
// retention window. The window is also the idempotency/replay horizon: after
// it, old operation receipts and consumption receipts may no longer deduplicate
// a replay. Unfinished work is never deleted: unpublished outbox rows,
// retryable delivery records and the outbox events/receipts they depend on
// stay until the relay or retry scanner settles them.
type RetentionSweeper struct {
	store     RetentionStore
	retention time.Duration
	batch     int
	interval  time.Duration
	now       func() time.Time
}

func NewRetentionSweeper(store RetentionStore, retention time.Duration, batch int, interval time.Duration) (*RetentionSweeper, error) {
	if store == nil {
		return nil, errors.New("consumer: retention store is required")
	}
	if retention <= 0 {
		return nil, errors.New("consumer: retention window must be positive")
	}
	if batch <= 0 {
		return nil, errors.New("consumer: retention batch must be positive")
	}
	if interval <= 0 {
		return nil, errors.New("consumer: retention interval must be positive")
	}
	return &RetentionSweeper{
		store: store, retention: retention, batch: batch, interval: interval, now: time.Now,
	}, nil
}

// SweepOnce deletes every eligible row older than the cutoff in bounded
// batches. The cutoff is fixed at the start of the pass, so the eligible set
// only shrinks and the loop terminates even under continuous new writes.
func (s *RetentionSweeper) SweepOnce(ctx context.Context) (RetentionReport, error) {
	var report RetentionReport
	if s == nil || s.store == nil {
		return report, errors.New("consumer: retention sweeper is not configured")
	}
	now := s.now
	if now == nil {
		now = time.Now
	}
	cutoff := now().UTC().Add(-s.retention)
	targets := []struct {
		sweep func(context.Context, time.Time, int) (int64, error)
		dest  *int64
	}{
		{s.store.SweepDeliveryRecords, &report.DeliveryRecords},
		{s.store.SweepOutboxEvents, &report.OutboxEvents},
		{s.store.SweepConsumerReceipts, &report.ConsumerReceipts},
		{s.store.SweepOperationRecords, &report.OperationRecords},
	}
	for _, target := range targets {
		for {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			n, err := target.sweep(ctx, cutoff, s.batch)
			if err != nil {
				return report, err
			}
			*target.dest += n
			if n < int64(s.batch) {
				break
			}
		}
	}
	return report, nil
}

// Run sweeps at a fixed interval until ctx is cancelled. The report callback
// is required: cleanup errors are never swallowed.
func (s *RetentionSweeper) Run(ctx context.Context, report func(RetentionReport, error)) error {
	if s == nil {
		return errors.New("consumer: retention sweeper is not configured")
	}
	if report == nil {
		return errors.New("consumer: retention report callback is required")
	}
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			rep, err := s.SweepOnce(ctx)
			report(rep, err)
		}
	}
}

// GormRetentionStore is the production RetentionStore. Each batch runs in its
// own system transaction: ids are selected first and the DELETE re-applies the
// same predicate, so a concurrent state transition keeps the row.
type GormRetentionStore struct {
	store *db.Store
}

func NewGormRetentionStore(store *db.Store) *GormRetentionStore {
	return &GormRetentionStore{store: store}
}

var _ RetentionStore = (*GormRetentionStore)(nil)

func retentionDeliveryCondition(cutoff time.Time) (string, []any) {
	return "status IN ? AND updated_at < ?", []any{terminalDeliveryStatuses, cutoff}
}

func retentionOutboxCondition(cutoff time.Time) (string, []any) {
	// Published rows are removed only after every delivery target for the
	// event reached a terminal state: the retry scanner needs the original
	// outbox envelope to recover pending/failed/unknown targets.
	return "published_at IS NOT NULL AND published_at < ? AND NOT EXISTS (" +
			"SELECT 1 FROM delivery_records dr WHERE dr.event_id = outbox_events.id AND dr.status IN ?)",
		[]any{cutoff, retryableDeliveryStatuses}
}

func retentionReceiptCondition(cutoff time.Time) (string, []any) {
	// A receipt still referenced by an unfinished delivery must survive so
	// the retry plan keeps its event-scoped serialization and dedupe.
	return "created_at < ? AND NOT EXISTS (" +
			"SELECT 1 FROM delivery_records dr WHERE dr.event_id = consumer_receipts.event_id AND dr.status IN ?)",
		[]any{cutoff, retryableDeliveryStatuses}
}

func retentionOperationCondition(cutoff time.Time) (string, []any) {
	return "created_at < ?", []any{cutoff}
}

func (s *GormRetentionStore) SweepDeliveryRecords(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
	return s.sweep(ctx, "delivery_records", "id", &DeliveryRecord{}, retentionDeliveryCondition, cutoff, batch)
}

func (s *GormRetentionStore) SweepOutboxEvents(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
	return s.sweep(ctx, "outbox_events", "id", &uow.Outbox{}, retentionOutboxCondition, cutoff, batch)
}

func (s *GormRetentionStore) SweepConsumerReceipts(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
	return s.sweep(ctx, "consumer_receipts", "event_id", &ConsumerReceipt{}, retentionReceiptCondition, cutoff, batch)
}

func (s *GormRetentionStore) SweepOperationRecords(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
	return s.sweep(ctx, "operation_records", "id", &uow.Operation{}, retentionOperationCondition, cutoff, batch)
}

func (s *GormRetentionStore) sweep(
	ctx context.Context,
	table string,
	idColumn string,
	model any,
	condition func(time.Time) (string, []any),
	cutoff time.Time,
	batch int,
) (int64, error) {
	if s == nil || s.store == nil {
		return 0, errors.New("consumer: retention store is not configured")
	}
	if batch <= 0 {
		return 0, errors.New("consumer: retention batch must be positive")
	}
	var deleted int64
	err := withSystemDB(ctx, s.store, "retention sweep deletes terminal "+table+" rows", func(q *gorm.DB) error {
		cond, args := condition(cutoff)
		var ids []string
		if err := q.Model(model).Where(cond, args...).Order(idColumn).Limit(batch).Pluck(idColumn, &ids).Error; err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		res := q.Where(cond, args...).Where(idColumn+" IN ?", ids).Delete(model)
		if res.Error != nil {
			return res.Error
		}
		deleted = res.RowsAffected
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("consumer: sweep %s: %w", table, err)
	}
	return deleted, nil
}
