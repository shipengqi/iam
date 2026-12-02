// Package outbox owns durable event writes and the worker-side relay that
// publishes committed rows with a lease and bounded retry/DLQ handling.
package outbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/retrypolicy"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrInvalidEvent = errors.New("outbox: topic, tenant and event ID are required")

// Publisher is the minimal delivery seam used by the relay. A real MQ queue,
// a test recorder or a fault injector can implement it.
type Publisher interface {
	Publish(ctx context.Context, topic string, event mq.Event) error
}

// Writer persists an event in the primary database. It never talks to the
// broker: a broker outage must not turn a committed business write into an
// ambiguous synchronous publish failure.
type Writer struct{ store *db.Store }

func NewWriter(store *db.Store) *Writer { return &Writer{store: store} }

func (w *Writer) Publish(ctx context.Context, topic string, event mq.Event) error {
	if w == nil || w.store == nil {
		return errors.New("outbox: writer is not configured")
	}
	if topic == "" {
		return ErrInvalidEvent
	}
	// The writer is a durable producer: the caller supplies the event ID and
	// NewEvent owns field validation plus the single UTC normalization.
	envelope, err := mq.NewEvent(mq.EventSpec{
		ID: event.ID, Type: event.Type, TenantID: event.TenantID, Version: event.Version,
		Payload: event.Payload, OccurredAt: event.OccurredAt, Durable: true,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidEvent, err)
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	sysCtx := domain.WithSystemCall(ctx)
	return w.store.Within(sysCtx, nil, func(txctx context.Context) error {
		spec, _ := db.System("outbox writer persists a trusted event fact")
		q, err := w.store.Query(txctx, spec)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		return q.Create(&uow.Outbox{
			ID: envelope.ID, TenantID: envelope.TenantID, Topic: topic,
			EventJSON: string(body), CreatedAt: now, AvailableAt: now,
		}).Error
	})
}

// DeadLetter records an event whose bounded retries were exhausted. Keeping
// the original envelope makes re-drive and investigation possible without
// silently dropping the fact.
type DeadLetter struct {
	ID             string `gorm:"primaryKey"`
	TenantID       string
	Topic          string
	EventJSON      string
	Attempts       int
	LastError      string
	CreatedAt      time.Time
	DeadLetteredAt time.Time
}

func (DeadLetter) TableName() string { return "outbox_dead_letters" }

// Relay claims pending rows, publishes them and records success, retry or
// dead-letter state. It is safe to run several relays against one outbox:
// FOR UPDATE SKIP LOCKED and lease ownership prevent concurrent delivery.
type Relay struct {
	store     *db.Store
	publisher Publisher
	owner     string

	Batch        int
	LeaseTTL     time.Duration
	MaxAttempts  int
	RetryBase    time.Duration
	RetryMax     time.Duration
	PollInterval time.Duration
	// TenantID scopes claims for tests and targeted operational re-drives.
	// Production leaves it empty so one relay serves every tenant.
	TenantID string
	Log      *slog.Logger
}

// Outcome is one relay delivery decision.
type Outcome struct {
	ID       string
	Topic    string
	Attempts int
	State    string // published | retry | dead
	Err      string
}

func NewRelay(store *db.Store, publisher Publisher, owner string) *Relay {
	if owner == "" {
		id, err := mq.NewID()
		if err != nil {
			// A lease label is not an event ID; keep the relay usable if the
			// random source fails instead of refusing to start.
			owner = fmt.Sprintf("relay_%d", time.Now().UnixNano())
		} else {
			owner = id
		}
	}
	return &Relay{
		store: store, publisher: publisher, owner: owner,
		Batch: 32, LeaseTTL: 30 * time.Second, MaxAttempts: 5,
		RetryBase: time.Second, RetryMax: 10 * time.Minute,
		PollInterval: 200 * time.Millisecond,
	}
}

func (r *Relay) Owner() string { return r.owner }

// Run polls until the process context is cancelled. Individual delivery
// errors are recorded on the row and do not stop the relay.
func (r *Relay) Run(ctx context.Context) error {
	ticker := time.NewTicker(r.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			outcomes, err := r.ProcessOnce(ctx)
			if err != nil && r.log() != nil {
				r.log().Warn("outbox relay claim failed", "owner", r.owner, "error", err)
			}
			for _, o := range outcomes {
				if r.log() != nil {
					r.log().Info("outbox relay delivery", "owner", r.owner, "id", o.ID,
						"topic", o.Topic, "attempts", o.Attempts, "state", o.State, "error", o.Err)
				}
			}
		}
	}
}

func (r *Relay) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return nil
}

// ProcessOnce delivers at most Batch claims. It is also the seam used by
// deterministic tests and by one-shot operational re-drives.
func (r *Relay) ProcessOnce(ctx context.Context) ([]Outcome, error) {
	rows, err := r.claim(ctx)
	if err != nil {
		return nil, err
	}
	outcomes := make([]Outcome, 0, len(rows))
	for _, row := range rows {
		outcome := r.deliver(ctx, row)
		outcomes = append(outcomes, outcome)
	}
	return outcomes, nil
}

func (r *Relay) claim(ctx context.Context) ([]uow.Outbox, error) {
	if r == nil || r.store == nil || r.publisher == nil {
		return nil, errors.New("outbox: relay is not configured")
	}
	batch := r.Batch
	if batch <= 0 {
		batch = 32
	}
	lease := r.LeaseTTL
	if lease <= 0 {
		lease = 30 * time.Second
	}
	var rows []uow.Outbox
	sysCtx := domain.WithSystemCall(ctx)
	err := r.store.Within(sysCtx, nil, func(txctx context.Context) error {
		spec, _ := db.System("outbox relay claims rows for delivery")
		q, err := r.store.Query(txctx, spec)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		query := q.Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"}).
			Where("published_at IS NULL AND (lease_until IS NULL OR lease_until < ?) AND available_at <= ?", now, now)
		if r.TenantID != "" {
			query = query.Where("tenant_id = ?", r.TenantID)
		}
		if err := query.Order("created_at").Limit(batch).Find(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		ids := make([]string, 0, len(rows))
		for i := range rows {
			ids = append(ids, rows[i].ID)
			rows[i].Attempts++
			owner := r.owner
			until := now.Add(lease)
			rows[i].LeaseOwner = &owner
			rows[i].LeaseUntil = &until
		}
		return q.Model(&uow.Outbox{}).Where("id IN ?", ids).Updates(map[string]any{
			"lease_owner": r.owner,
			"lease_until": now.Add(lease),
			"attempts":    gorm.Expr("attempts + 1"),
		}).Error
	})
	return rows, err
}

func (r *Relay) deliver(ctx context.Context, row uow.Outbox) Outcome {
	outcome := Outcome{ID: row.ID, Topic: row.Topic, Attempts: row.Attempts, State: "retry"}
	var event mq.Event
	err := json.Unmarshal([]byte(row.EventJSON), &event)
	if err == nil && (event.ID == "" || event.TenantID == "" || row.Topic == "") {
		err = fmt.Errorf("%w: envelope missing id/tenant/topic", ErrInvalidEvent)
	}
	if err == nil {
		err = r.publisher.Publish(ctx, row.Topic, event)
	}
	if err == nil {
		outcome.State = "published"
		if markErr := r.markPublished(ctx, row); markErr != nil {
			outcome.Err = markErr.Error()
		}
		return outcome
	}
	outcome.Err = err.Error()
	if row.Attempts >= r.maxAttempts() {
		outcome.State = "dead"
		if deadErr := r.deadLetter(ctx, row, err.Error()); deadErr != nil {
			outcome.Err += "; dead-letter: " + deadErr.Error()
		}
		return outcome
	}
	if retryErr := r.markRetry(ctx, row, r.retryDelay(row.Attempts), outboxError(err)); retryErr != nil {
		outcome.Err += "; retry-state: " + retryErr.Error()
	}
	return outcome
}

// policy projects the relay's configurable fields onto the shared curve.
func (r *Relay) policy() retrypolicy.Policy {
	return retrypolicy.Policy{MaxAttempts: r.MaxAttempts, Base: r.RetryBase, Max: r.RetryMax}
}

func (r *Relay) maxAttempts() int { return r.policy().Normalize().MaxAttempts }

func (r *Relay) retryDelay(attempt int) time.Duration { return r.policy().Delay(attempt) }

func (r *Relay) withSystem(ctx context.Context, fn func(context.Context, *gorm.DB) error) error {
	sysCtx := domain.WithSystemCall(ctx)
	return r.store.Within(sysCtx, nil, func(txctx context.Context) error {
		spec, _ := db.System("outbox relay updates delivery state")
		q, err := r.store.Query(txctx, spec)
		if err != nil {
			return err
		}
		return fn(txctx, q)
	})
}

func (r *Relay) markPublished(ctx context.Context, row uow.Outbox) error {
	return r.withSystem(ctx, func(_ context.Context, q *gorm.DB) error {
		now := time.Now().UTC()
		return q.Model(&uow.Outbox{}).Where("id = ? AND lease_owner = ?", row.ID, r.owner).
			Updates(map[string]any{"published_at": now, "lease_until": nil, "lease_owner": nil, "last_error": nil}).Error
	})
}

func (r *Relay) markRetry(ctx context.Context, row uow.Outbox, delay time.Duration, reason string) error {
	return r.withSystem(ctx, func(_ context.Context, q *gorm.DB) error {
		return q.Model(&uow.Outbox{}).Where("id = ? AND lease_owner = ?", row.ID, r.owner).
			Updates(map[string]any{
				"available_at": time.Now().UTC().Add(delay),
				"lease_until":  nil, "lease_owner": nil, "last_error": reason,
			}).Error
	})
}

func (r *Relay) deadLetter(ctx context.Context, row uow.Outbox, reason string) error {
	return r.withSystem(ctx, func(_ context.Context, q *gorm.DB) error {
		now := time.Now().UTC()
		dead := DeadLetter{
			ID: row.ID, TenantID: row.TenantID, Topic: row.Topic, EventJSON: row.EventJSON,
			Attempts: row.Attempts, LastError: reason, CreatedAt: row.CreatedAt, DeadLetteredAt: now,
		}
		if err := q.Clauses(clause.OnConflict{DoNothing: true}).Create(&dead).Error; err != nil {
			return err
		}
		return q.Where("id = ? AND lease_owner = ?", row.ID, r.owner).Delete(&uow.Outbox{}).Error
	})
}

func outboxError(err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	if len(message) > 2000 {
		return message[:2000]
	}
	return message
}

// Stats reports pending, published and dead-letter counts for observability.
func (r *Relay) Stats(ctx context.Context) (pending, published, dead int64, err error) {
	sysCtx := domain.WithSystemCall(ctx)
	err = r.store.Within(sysCtx, nil, func(txctx context.Context) error {
		spec, _ := db.System("outbox relay reads delivery metrics")
		q, queryErr := r.store.Query(txctx, spec)
		if queryErr != nil {
			return queryErr
		}
		pendingQ := q.Model(&uow.Outbox{}).Where("published_at IS NULL")
		publishedQ := q.Model(&uow.Outbox{}).Where("published_at IS NOT NULL")
		deadQ := q.Model(&DeadLetter{})
		if r.TenantID != "" {
			pendingQ = pendingQ.Where("tenant_id = ?", r.TenantID)
			publishedQ = publishedQ.Where("tenant_id = ?", r.TenantID)
			deadQ = deadQ.Where("tenant_id = ?", r.TenantID)
		}
		if err := pendingQ.Count(&pending).Error; err != nil {
			return err
		}
		if err := publishedQ.Count(&published).Error; err != nil {
			return err
		}
		return deadQ.Count(&dead).Error
	})
	return
}
