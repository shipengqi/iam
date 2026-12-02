package repository

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/uow"
)

func TestUserAction(t *testing.T) {
	if got := userAction(context.Background(), "user.update"); got != "user.update" {
		t.Fatalf("fallback = %q, want user.update", got)
	}
	ctx := uow.WithAction(context.Background(), "user.suspended")
	if got := userAction(ctx, "user.update"); got != "user.suspended" {
		t.Fatalf("caller action = %q, want user.suspended", got)
	}
}
