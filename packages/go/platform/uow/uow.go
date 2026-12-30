// Package uow commits domain changes, authoritative policy versions, durable
// event facts and optional operation results in the same primary DB transaction.
package uow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/auditchain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	ErrOperationConflict          = errors.New("uow: operation ID reused with different input")
	ErrNestedOperationUnsupported = errors.New("uow: nested execution cannot declare operation ID or native audit")
)

type activeUowKey struct{}

type activeUow struct {
	store    *db.Store
	tenantID string
	policy   *bool
	// locked records whether the tenant authority row is already locked by
	// this transaction. Non-policy writes do not take it up front, but a
	// nested policy-changing call still acquires it before mutating state.
	locked bool
}

// AuditFact selects the existing audit.logged schema for a mutation. It may
// accompany a policy change: the transaction still commits the policy hint
// alongside the audit fact so policy propagation is never replaced.
// Identity, event ID and time are always supplied by the transaction module.
type AuditFact struct {
	Resource  string
	Outcome   string
	Details   map[string]any
	IP        string
	UserAgent string
}

type Request struct {
	Action   string
	Affected []string
	// Audit preserves native audit subscribers; nil uses the domain-change fact.
	// A policy-changing transaction still commits its policy hint in addition.
	Audit *AuditFact
	// OperationID is scoped to the trusted actor, identity domain, target tenant
	// and action. Input must describe the complete intent, excluding secrets.
	OperationID string
	Input       json.RawMessage
	Policy      bool
	// Serialize keeps the tenant authority row lock even when Policy is false.
	// Use it only when the operation's concurrency guard depends on persisted
	// state read inside fn (for example optimistic version checks); ordinary
	// audit-only writes leave it false so they do not serialize on that row.
	Serialize bool
	// requiresLock marks conditional-policy transactions (ExecuteWhen) whose
	// changed decision is made from locked persisted state.
	requiresLock bool
}
type Result struct {
	Value    json.RawMessage
	Replayed bool
	Version  int64
}
type Operation struct {
	ID               string `gorm:"primaryKey"`
	TenantID         string
	IdentityTenantID string
	ActorID          string
	Action           string
	InputHash        string
	ResultJSON       string
	PolicyVersion    int64
	CreatedAt        time.Time
}

func (Operation) TableName() string { return "operation_records" }

// Outbox is the durable envelope and minimal audit fact. Delivery state belongs
// to the worker relay (F1); a broker outage never turns a committed write into
// an ambiguous synchronous publishing error.
type Outbox struct {
	ID          string `gorm:"primaryKey"`
	TenantID    string
	Topic       string
	EventJSON   string
	CreatedAt   time.Time
	AvailableAt time.Time
	LeaseOwner  *string
	LeaseUntil  *time.Time
	Attempts    int
	PublishedAt *time.Time
	LastError   *string
}

func (Outbox) TableName() string { return "outbox_events" }

type Store struct{ db *db.Store }

func New(store *db.Store) *Store { return &Store{store} }

// Execute serializes each tenant's mutations on the authority row. Repeated
// committed operations return the saved result without running fn or bumping
// a credential/policy version again. Rolled back operations leave no receipt.
// Current authorization must be checked before calling Execute, including replay.
func (s *Store) Execute(ctx context.Context, req Request, fn func(context.Context) (json.RawMessage, error)) (Result, error) {
	var result Result
	tid, err := db.ResolveTenant(ctx)
	if err != nil {
		return result, err
	}
	if tid == "" || req.Action == "" {
		return result, db.ErrTenantContextMissing
	}
	if req.Audit != nil && (req.Audit.Resource == "" || req.Audit.Outcome == "") {
		return result, errors.New("uow: native audit resource and outcome required")
	}
	// When an outer uow.Execute already owns the tenant lock, version bump and
	// durable audit fact for this business operation, nested repository Change/
	// Record calls join that enclosing UoW via a savepoint: they propagate
	// Policy:true upward only upon success and never emit duplicate policy_version
	// bumps or inner persistence-named outbox rows.
	if outer, ok := ctx.Value(activeUowKey{}).(*activeUow); ok {
		if outer.store != s.db || outer.tenantID != tid {
			return result, db.ErrTenantMismatch
		}
		if req.OperationID != "" || req.Audit != nil {
			return result, ErrNestedOperationUnsupported
		}
		needsLock := req.Policy || req.Serialize || req.requiresLock
		var value json.RawMessage
		policy := req.Policy
		err := s.db.Within(ctx, nil, func(txctx context.Context) error {
			if needsLock && !outer.locked {
				if err := lockTenantRow(txctx, s.db, tid); err != nil {
					return err
				}
				outer.locked = true
			}
			txctx = context.WithValue(txctx, policyKey{}, &policy)
			var fnErr error
			value, fnErr = fn(txctx)
			if fnErr != nil {
				return fnErr
			}
			return nil
		})
		if err != nil {
			return Result{}, err
		}
		if policy {
			*outer.policy = true
		}
		if len(value) == 0 {
			value = json.RawMessage("null")
		}
		if !json.Valid(value) {
			return Result{}, errors.New("uow: invalid operation result")
		}
		return Result{Value: value}, nil
	}
	actor, _ := domain.UserIDFromContext(ctx)
	identity, _ := domain.IdentityTenantIDFromContext(ctx)
	if identity == "" {
		identity = tid
	}
	if req.OperationID != "" && (actor == "" || !json.Valid(req.Input)) {
		return result, ErrOperationConflict
	}
	// 业务回调 repositories 通过 tenantForDeclared / QueryTenant 解析租户，它们都
	// 经 db.ResolveTenant；system 标记的 ctx 会让解析返回空租户，把合法写入误判为
	// 跨租户。因此事务用租户 ctx 开启，回调拿到带租户的 txctx；权威行、策略版本与
	// outbox 这些平台级表另取 system 句柄，仍落在同一事务句柄上，原子性不变。
	systemSpec, err := db.System("unit of work authority, operation receipt and outbox")
	if err != nil {
		return result, err
	}
	// The tenant authority row is the serialization point for policy version
	// bumps, conditional changes and operation receipts. Plain audit-only
	// writes (Record, non-policy Execute without OperationID/Serialize) only
	// read the tenant row without locking, so they neither serialize against
	// each other nor contend with worker delivery planning.
	lockTenant := req.Policy || req.Serialize || req.requiresLock || req.OperationID != ""
	err = s.db.Within(ctx, nil, func(txctx context.Context) error {
		q, err := s.db.Query(txctx, systemSpec)
		if err != nil {
			return err
		}
		var tenant domain.Tenant
		tenantQuery := q
		if lockTenant {
			tenantQuery = q.Clauses(clause.Locking{Strength: "UPDATE"})
		}
		if err := tenantQuery.First(&tenant, "id = ? AND deleted_at IS NULL", tid).Error; err != nil {
			return err
		}
		var key, hash string
		if req.OperationID != "" {
			keyBytes, _ := json.Marshal([]string{identity, actor, tid, req.Action, req.OperationID})
			h := sha256.Sum256(keyBytes)
			key = hex.EncodeToString(h[:])
			var canonical any
			decoder := json.NewDecoder(bytes.NewReader(req.Input))
			decoder.UseNumber()
			if err := decoder.Decode(&canonical); err != nil {
				return err
			}
			canonicalBytes, _ := json.Marshal(canonical)
			h = sha256.Sum256(canonicalBytes)
			hash = hex.EncodeToString(h[:])
			var old Operation
			err := q.First(&old, "id = ?", key).Error
			if err == nil {
				if old.InputHash != hash {
					return ErrOperationConflict
				}
				result = Result{Value: json.RawMessage(old.ResultJSON), Replayed: true, Version: old.PolicyVersion}
				return nil
			}
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
		}
		policy := req.Policy
		txctx = context.WithValue(txctx, policyKey{}, &policy)
		txctx = context.WithValue(txctx, activeUowKey{}, &activeUow{
			store:    s.db,
			tenantID: tid,
			policy:   &policy,
			locked:   lockTenant,
		})
		value, err := fn(txctx)
		if err != nil {
			return err
		}
		if len(value) == 0 {
			value = json.RawMessage("null")
		}
		if !json.Valid(value) {
			return errors.New("uow: invalid operation result")
		}
		version := tenant.PolicyVersion
		if policy {
			res := q.Unscoped().Model(&domain.Tenant{}).Where("id = ? AND deleted_at IS NULL", tid).
				UpdateColumn("policy_version", gorm.Expr("policy_version + 1"))
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return gorm.ErrRecordNotFound
			}
		}
		if err := q.Unscoped().Model(&domain.Tenant{}).Where("id = ?", tid).Select("policy_version").Scan(&version).Error; err != nil {
			return err
		}
		now := time.Now().UTC()
		// Durable facts: every ID is minted here, before any envelope is
		// built, so a replay of the operation cannot produce a new identity.
		// A policy change commits two rows in this transaction: the policy
		// hint that makes replicas reload authorization, and an audit fact
		// that the worker projects into audit_logs. They carry distinct IDs
		// because each outbox row is one delivered event.
		auditID, err := mq.NewID()
		if err != nil {
			return err
		}
		payload, err := mq.EncodeDomainChange(mq.DomainChange{
			TenantID: tid, Version: version, Affected: req.Affected, Reload: policy,
			Action: req.Action, ActorID: actor, IdentityTenantID: identity, OperationID: key,
		})
		if err != nil {
			return err
		}
		auditType, auditPayload := mq.EventDomainChanged, payload
		if req.Audit != nil {
			details := make(map[string]any, len(req.Audit.Details)+3)
			for key, value := range req.Audit.Details {
				details[key] = value
			}
			details["identity_tenant_id"] = identity
			details["affected"] = append([]string(nil), req.Affected...)
			delete(details, "operation_id")
			if key != "" {
				details["operation_id"] = key
			}
			auditPayload, err = json.Marshal(auditchain.AuditEvent{
				ID: auditID, TenantID: tid, ActorID: actor, Action: req.Action,
				Resource: req.Audit.Resource, Outcome: req.Audit.Outcome,
				IP: req.Audit.IP, UserAgent: req.Audit.UserAgent,
				OccurredAt: now, Details: details,
			})
			if err != nil {
				return err
			}
			auditType = mq.EventAuditLogged
		}
		if err := appendFact(q, auditID, tid, "audit", auditType, auditPayload, now); err != nil {
			return err
		}
		if policy {
			hintID, err := mq.NewID()
			if err != nil {
				return err
			}
			if err := appendFact(q, hintID, tid, "policy", mq.EventPolicyChanged, payload, now); err != nil {
				return err
			}
		}
		if key != "" {
			if err := q.Create(&Operation{ID: key, TenantID: tid, IdentityTenantID: identity, ActorID: actor, Action: req.Action, InputHash: hash, ResultJSON: string(value), PolicyVersion: version, CreatedAt: now}).Error; err != nil {
				return err
			}
		}
		result = Result{Value: value, Version: version}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

// lockTenantRow acquires the tenant authority row lock inside an existing
// transaction. Nested policy-changing calls use it when their enclosing
// non-policy transaction did not take the lock up front.
func lockTenantRow(ctx context.Context, store *db.Store, tid string) error {
	spec, err := db.System("unit of work tenant authority lock")
	if err != nil {
		return err
	}
	q, err := store.Query(ctx, spec)
	if err != nil {
		return err
	}
	var tenant domain.Tenant
	return q.Clauses(clause.Locking{Strength: "UPDATE"}).First(&tenant, "id = ? AND deleted_at IS NULL", tid).Error
}

// appendFact builds one durable envelope and appends its outbox row inside the
// caller's transaction. Topic and event type are supplied by the caller so a
// policy change can commit both its policy hint and its audit fact atomically.
func appendFact(q *gorm.DB, id, tenantID, topic, eventType string, payload json.RawMessage, at time.Time) error {
	envelope, err := mq.NewEvent(mq.EventSpec{
		ID: id, Type: eventType, TenantID: tenantID, Payload: payload,
		OccurredAt: at, Durable: true,
	})
	if err != nil {
		return err
	}
	event, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	return q.Create(&Outbox{ID: id, TenantID: tenantID, Topic: topic, EventJSON: string(event), CreatedAt: at, AvailableAt: at}).Error
}

// Change is for single durable mutations without a recoverable response. A
// compound business operation uses Execute around all its repository calls.
func (s *Store) Change(ctx context.Context, action string, affected []string, fn func(context.Context) error) error {
	_, err := s.Execute(ctx, Request{Action: action, Affected: affected, Policy: true}, func(txctx context.Context) (json.RawMessage, error) { return nil, fn(txctx) })
	return err
}

// Record commits an event without changing the policy version.
func (s *Store) Record(ctx context.Context, action string, affected []string, fn func(context.Context) error) error {
	_, err := s.Execute(ctx, Request{Action: action, Affected: affected}, func(txctx context.Context) (json.RawMessage, error) { return nil, fn(txctx) })
	return err
}

type policyKey struct{}

// ChangeWhen decides whether authorization changed from locked persisted state.
func (s *Store) ChangeWhen(ctx context.Context, action string, affected []string, fn func(context.Context) (bool, error)) (int64, error) {
	result, err := s.ExecuteWhen(ctx, Request{Action: action, Affected: affected}, func(txctx context.Context) (bool, json.RawMessage, error) {
		changed, err := fn(txctx)
		return changed, nil, err
	})
	return result.Version, err
}

// ExecuteWhen combines a recoverable result with a policy change determined
// from locked persisted state. A replay skips mutation and version advancement.
func (s *Store) ExecuteWhen(ctx context.Context, req Request, fn func(context.Context) (bool, json.RawMessage, error)) (Result, error) {
	req.Policy = false
	req.requiresLock = true
	return s.Execute(ctx, req, func(txctx context.Context) (json.RawMessage, error) {
		changed, value, err := fn(txctx)
		policy := txctx.Value(policyKey{}).(*bool)
		*policy = *policy || changed
		return value, err
	})
}

type operationKey struct{}

// WithOperationID attaches a caller's retry key; it conveys no authority.
func WithOperationID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, operationKey{}, id)
}
func OperationID(ctx context.Context) string { id, _ := ctx.Value(operationKey{}).(string); return id }

type actionKey struct{}

// WithAction carries the domain action of a write across a repository seam.
// It describes intent only; it never grants authority.
func WithAction(ctx context.Context, action string) context.Context {
	return context.WithValue(ctx, actionKey{}, action)
}

// Action returns the domain action supplied by the caller, or "" if none was
// attached. Repositories use it so an Audit Event names a business fact rather
// than the persistence method that happened to write it.
func Action(ctx context.Context) string { action, _ := ctx.Value(actionKey{}).(string); return action }
