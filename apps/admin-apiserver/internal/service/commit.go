package service

import (
	"context"
	"encoding/json"

	"github.com/iam-platform/iam/packages/go/platform/uow"
)

// UnitOfWork is the transactional commit seam for compound operations that
// carry policy versions, durable audit facts, and optional idempotency
// receipts. Production injects *uow.Store; in-memory tests cross the same seam.
type UnitOfWork interface {
	Execute(ctx context.Context, req uow.Request,
		fn func(context.Context) (json.RawMessage, error)) (uow.Result, error)
}

// AuditRecorder is the non-policy transactional audit seam shared by user,
// tenant branding, and app branding services. Production injects *uow.Store;
// tests cross the same seam without per-service duplicate interfaces.
type AuditRecorder interface {
	Record(ctx context.Context, action string, affected []string, fn func(context.Context) error) error
}
