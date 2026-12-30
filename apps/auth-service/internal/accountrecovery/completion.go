package accountrecovery

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/outbox"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ResetChange is private to the recovery implementation's persistence seam.
// Validate runs against the locked account, only for an uncommitted operation.
// Neither the raw recovery token nor password is persisted in the receipt.
type ResetChange struct {
	UserID, TokenHash, Password, NewHash string
	HistoryCount                         int
	Validate                             func(context.Context, *domain.User) error
	Notification                         func(context.Context, *domain.User) (mq.Event, error)
}

type ResetOutcome struct {
	User     *domain.User
	Replayed bool
	// SQL queues notification in the password transaction. Memory returns the
	// prepared event for post-commit delivery through its explicit adapter.
	Notification       *mq.Event
	NotificationQueued bool
	NotificationError  error
}

// EmailVerifyChange is the persistence seam for email verification. Email is
// the address bound by the verification token; only that address may be marked
// verified. Validate rechecks the still-current recovery authority inside the
// transaction and only runs for an uncommitted operation.
type EmailVerifyChange struct {
	UserID, TokenHash, Email string
	Validate                 func(context.Context, *domain.User) error
}

type EmailVerifyOutcome struct {
	User     *domain.User
	Replayed bool
}

// Completion commits password reset and email verification together with their
// durable receipts and audit facts. A failed commit leaves the recovery link
// usable; a committed operation is recovered by its receipt.
type Completion interface {
	Complete(context.Context, ResetChange) (ResetOutcome, error)
	VerifyEmail(context.Context, EmailVerifyChange) (EmailVerifyOutcome, error)
}

type resetReceipt struct {
	CredentialVersion int64 `json:"credential_version"`
}

// emailVerifyReceipt binds the committed verification to the digest of the
// verified address without persisting the address or token itself.
type emailVerifyReceipt struct {
	EmailHash string `json:"email_hash"`
}

func resetAccountError(err error) error {
	if errors.Is(err, usecase.ErrUserNotFound) || errors.Is(err, gorm.ErrRecordNotFound) ||
		errors.Is(err, usecase.ErrEmailVerificationConflict) {
		return ErrInvalidToken
	}
	if err != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "account store unavailable", nil)
	}
	return nil
}

func verifyEmailInput(ctx context.Context, change EmailVerifyChange) (context.Context, uow.Request, error) {
	tid, err := db.ResolveTenant(ctx)
	if err != nil || tid == "" || change.UserID == "" || change.TokenHash == "" ||
		normalizeEmail(change.Email) == "" || change.Validate == nil {
		return ctx, uow.Request{}, response.NewAPIError(response.CodeStateUnavailable, "email verification completion not configured", nil)
	}
	// The actor comes from verified recovery authority, never caller-supplied
	// identity metadata. Verification is always inside this identity realm.
	ctx = domain.WithIdentityTenant(domain.WithUser(ctx, change.UserID), tid)
	input, _ := json.Marshal([]string{"email_verify", change.UserID, normalizeEmail(change.Email)})
	return ctx, uow.Request{
		Action: "account.email_verified", Affected: []string{change.UserID}, OperationID: change.TokenHash, Input: input,
		Audit: &uow.AuditFact{Resource: "account", Outcome: "success", Details: map[string]any{"purpose": string(PurposeEmailVerify), "channel": "email"}},
	}, nil
}

func resetInput(ctx context.Context, change ResetChange) (context.Context, uow.Request, error) {
	tid, err := db.ResolveTenant(ctx)
	if err != nil || tid == "" || change.UserID == "" || change.TokenHash == "" || change.Password == "" || change.Validate == nil {
		return ctx, uow.Request{}, response.NewAPIError(response.CodeStateUnavailable, "recovery completion not configured", nil)
	}
	// The actor comes from verified recovery authority, never caller-supplied
	// identity metadata. Recovery is always inside this identity realm.
	ctx = domain.WithIdentityTenant(domain.WithUser(ctx, change.UserID), tid)
	input, _ := json.Marshal([]string{"password_reset", change.UserID})
	return ctx, uow.Request{
		Action: "account.password_reset", Affected: []string{change.UserID}, OperationID: change.TokenHash, Input: input,
		Audit: &uow.AuditFact{Resource: "account", Outcome: "success", Details: map[string]any{"purpose": string(PurposePasswordReset), "channel": "email"}},
	}, nil
}

type gormCompletion struct {
	store *db.Store
	users *usecase.GormUserStore
}

func NewGormCompletion(store *db.Store) Completion {
	if store == nil {
		panic("accountrecovery: completion database required")
	}
	return &gormCompletion{store: store, users: usecase.NewGormUserStore(store)}
}

func (s *gormCompletion) Complete(ctx context.Context, change ResetChange) (ResetOutcome, error) {
	ctx, req, err := resetInput(ctx, change)
	if err != nil {
		return ResetOutcome{}, err
	}
	tid, _ := db.ResolveTenant(ctx)
	var outcome ResetOutcome
	err = s.store.Within(ctx, nil, func(txctx context.Context) error {
		result, err := uow.New(s.store).Execute(txctx, req, func(txctx context.Context) (json.RawMessage, error) {
			user, err := s.lockedUser(txctx, change.UserID)
			if err != nil {
				return nil, err
			}
			if err := change.Validate(txctx, user); err != nil {
				return nil, err
			}
			if change.NewHash == "" {
				return nil, response.NewAPIError(response.CodeStateUnavailable, "password preparation failed", nil)
			}
			if err := s.users.UpdatePasswordWithHistory(txctx, tid, user.ID, user.PasswordHash, change.NewHash, change.HistoryCount); err != nil {
				return nil, err
			}
			notification, prepareErr := prepareResetNotification(txctx, change, user)
			outcome.NotificationError = prepareErr
			if notification != nil {
				if err := outbox.NewWriter(s.store).Publish(txctx, "notification", *notification); err != nil {
					return nil, err
				}
				outcome.NotificationQueued = true
			}
			return json.Marshal(resetReceipt{CredentialVersion: user.CredentialVersion + 1})
		})
		if err != nil {
			return err
		}
		var receipt resetReceipt
		if err := json.Unmarshal(result.Value, &receipt); err != nil {
			return err
		}
		// Replay cannot acknowledge an obsolete reset after another password change,
		// global sign-out, account suspension or deletion. Hold the row through commit.
		user, err := s.lockedUser(txctx, change.UserID)
		if err != nil {
			return err
		}
		if user.CredentialVersion != receipt.CredentialVersion || (result.Replayed && !passwordhash.Default().Verify(user.PasswordHash, change.Password)) {
			return ErrInvalidToken
		}
		outcome.User, outcome.Replayed = user, result.Replayed
		return nil
	})
	if errors.Is(err, uow.ErrOperationConflict) {
		err = ErrInvalidToken
	}
	if err != nil {
		var api *response.APIError
		if errors.Is(err, ErrInvalidToken) || errors.As(err, &api) {
			return ResetOutcome{}, err
		}
		return ResetOutcome{}, response.NewAPIError(response.CodeStateUnavailable, "recovery completion temporarily unavailable", nil)
	}
	return outcome, nil
}

func (s *gormCompletion) VerifyEmail(ctx context.Context, change EmailVerifyChange) (EmailVerifyOutcome, error) {
	ctx, req, err := verifyEmailInput(ctx, change)
	if err != nil {
		return EmailVerifyOutcome{}, err
	}
	tid, _ := db.ResolveTenant(ctx)
	var outcome EmailVerifyOutcome
	err = s.store.Within(ctx, nil, func(txctx context.Context) error {
		result, err := uow.New(s.store).Execute(txctx, req, func(txctx context.Context) (json.RawMessage, error) {
			user, err := s.lockedUser(txctx, change.UserID)
			if err != nil {
				return nil, err
			}
			// Only the still-unverified address bound by the token may change.
			// Re-verifying an already-verified or rebound address is not this
			// token's operation.
			if !eligible(user, emailUnverified) || !sameEmail(user.Email, change.Email) {
				return nil, ErrInvalidToken
			}
			if err := change.Validate(txctx, user); err != nil {
				return nil, err
			}
			if err := s.users.UpdateEmailVerified(txctx, tid, user.ID, user.Email); err != nil {
				return nil, resetAccountError(err)
			}
			return json.Marshal(emailVerifyReceipt{EmailHash: emailDigest(user.Email)})
		})
		if err != nil {
			return err
		}
		var receipt emailVerifyReceipt
		if err := json.Unmarshal(result.Value, &receipt); err != nil {
			return err
		}
		// Replay cannot acknowledge a completion after the account was
		// suspended/deleted or the address was rebound. Hold the row through
		// commit so the check matches the committed state.
		user, err := s.lockedUser(txctx, change.UserID)
		if err != nil {
			return err
		}
		if receipt.EmailHash == "" || receipt.EmailHash != emailDigest(change.Email) ||
			receipt.EmailHash != emailDigest(user.Email) || !alreadyVerified(user) {
			return ErrInvalidToken
		}
		outcome.User, outcome.Replayed = user, result.Replayed
		return nil
	})
	if errors.Is(err, uow.ErrOperationConflict) {
		err = ErrInvalidToken
	}
	if err != nil {
		var api *response.APIError
		if errors.Is(err, ErrInvalidToken) || errors.As(err, &api) {
			return EmailVerifyOutcome{}, err
		}
		return EmailVerifyOutcome{}, response.NewAPIError(response.CodeStateUnavailable, "recovery completion temporarily unavailable", nil)
	}
	return outcome, nil
}

func (s *gormCompletion) lockedUser(ctx context.Context, id string) (*domain.User, error) {
	q, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var user domain.User
	if err := q.Clauses(clause.Locking{Strength: "UPDATE"}).First(&user, "id = ? AND deleted_at IS NULL", id).Error; err != nil {
		return nil, resetAccountError(err)
	}
	if !eligible(&user, emailIgnored) {
		return nil, ErrInvalidToken
	}
	return &user, nil
}

// MemoryCompletion is a deterministic adapter for recovery outcome tests.
// The memory writer leaves its account unchanged on error and advances its
// credential generation exactly once on success. SQL
// rollback and commit ambiguity are tested against GormCompletion itself.
type MemoryCompletion struct {
	mu             sync.Mutex
	users          UserReader
	writer         UserWriter
	receipts       map[string]int64
	verifyReceipts map[string]string
}

func NewMemoryCompletion(users UserReader, writer UserWriter) *MemoryCompletion {
	if users == nil || writer == nil {
		panic("accountrecovery: completion account adapters required")
	}
	return &MemoryCompletion{
		users: users, writer: writer,
		receipts: make(map[string]int64), verifyReceipts: make(map[string]string),
	}
}

func verifyReceiptKey(tenantID, userID, tokenHash string) string {
	keyBytes, _ := json.Marshal([]string{"email_verify", tenantID, userID, tokenHash})
	return HashToken(string(keyBytes))
}

func (s *MemoryCompletion) Complete(ctx context.Context, change ResetChange) (ResetOutcome, error) {
	ctx, _, err := resetInput(ctx, change)
	if err != nil {
		return ResetOutcome{}, err
	}
	tid, _ := db.ResolveTenant(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	user, err := s.users.GetByID(ctx, change.UserID)
	if err != nil {
		return ResetOutcome{}, resetAccountError(err)
	}
	if !eligible(user, emailIgnored) {
		return ResetOutcome{}, ErrInvalidToken
	}
	keyBytes, _ := json.Marshal([]string{tid, change.UserID, change.TokenHash})
	key := HashToken(string(keyBytes))
	if receipt, ok := s.receipts[key]; ok {
		if receipt != user.CredentialVersion || !passwordhash.Default().Verify(user.PasswordHash, change.Password) {
			return ResetOutcome{}, ErrInvalidToken
		}
		clone := *user
		return ResetOutcome{User: &clone, Replayed: true}, nil
	}
	if err := change.Validate(ctx, user); err != nil {
		return ResetOutcome{}, err
	}
	notification, prepareErr := prepareResetNotification(ctx, change, user)
	completed := *user
	completed.PasswordHash = change.NewHash
	completed.CredentialVersion++
	if change.NewHash == "" {
		return ResetOutcome{}, response.NewAPIError(response.CodeStateUnavailable, "password preparation failed", nil)
	}
	if err := s.writer.UpdatePasswordWithHistory(ctx, tid, user.ID, user.PasswordHash, change.NewHash, change.HistoryCount); err != nil {
		return ResetOutcome{}, response.NewAPIError(response.CodeStateUnavailable, "recovery completion temporarily unavailable", nil)
	}
	s.receipts[key] = completed.CredentialVersion
	return ResetOutcome{User: &completed, Notification: notification, NotificationError: prepareErr}, nil
}

func (s *MemoryCompletion) VerifyEmail(ctx context.Context, change EmailVerifyChange) (EmailVerifyOutcome, error) {
	ctx, _, err := verifyEmailInput(ctx, change)
	if err != nil {
		return EmailVerifyOutcome{}, err
	}
	tid, _ := db.ResolveTenant(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	user, err := s.users.GetByID(ctx, change.UserID)
	if err != nil {
		return EmailVerifyOutcome{}, resetAccountError(err)
	}
	if !eligible(user, emailIgnored) {
		return EmailVerifyOutcome{}, ErrInvalidToken
	}
	key := verifyReceiptKey(tid, change.UserID, change.TokenHash)
	expected := emailDigest(change.Email)
	if receipt, ok := s.verifyReceipts[key]; ok {
		if receipt != expected || receipt != emailDigest(user.Email) || !alreadyVerified(user) {
			return EmailVerifyOutcome{}, ErrInvalidToken
		}
		clone := *user
		return EmailVerifyOutcome{User: &clone, Replayed: true}, nil
	}
	if !eligible(user, emailUnverified) || !sameEmail(user.Email, change.Email) {
		return EmailVerifyOutcome{}, ErrInvalidToken
	}
	if err := change.Validate(ctx, user); err != nil {
		return EmailVerifyOutcome{}, err
	}
	if err := s.writer.UpdateEmailVerified(ctx, tid, user.ID, user.Email); err != nil {
		if errors.Is(err, usecase.ErrEmailVerificationConflict) || errors.Is(err, usecase.ErrUserNotFound) {
			return EmailVerifyOutcome{}, ErrInvalidToken
		}
		return EmailVerifyOutcome{}, response.NewAPIError(response.CodeStateUnavailable, "recovery completion temporarily unavailable", nil)
	}
	s.verifyReceipts[key] = expected
	completed := *user
	return EmailVerifyOutcome{User: &completed}, nil
}

func prepareResetNotification(ctx context.Context, change ResetChange, user *domain.User) (*mq.Event, error) {
	if change.Notification == nil {
		return nil, nil
	}
	event, err := change.Notification(ctx, user)
	if err != nil {
		return nil, err
	}
	return &event, nil
}

var _ Completion = (*gormCompletion)(nil)
var _ Completion = (*MemoryCompletion)(nil)
