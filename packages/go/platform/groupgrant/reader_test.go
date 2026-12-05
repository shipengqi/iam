package groupgrant_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/groupgrant"
)

func TestReaderTenantGuardsFailClosedBeforeQuery(t *testing.T) {
	reader := groupgrant.NewReader(db.New(nil))
	if _, err := reader.Load(context.Background(), "t1"); !errors.Is(err, db.ErrTenantContextMissing) {
		t.Fatalf("missing tenant = %v", err)
	}
	ctx := domain.WithTenant(context.Background(), "t1")
	if _, err := reader.Load(ctx, "t2"); !errors.Is(err, db.ErrTenantMismatch) {
		t.Fatalf("tenant mismatch = %v", err)
	}
}
