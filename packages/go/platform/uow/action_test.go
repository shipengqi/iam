package uow

import (
	"context"
	"testing"
)

func TestActionRoundTrip(t *testing.T) {
	if got := Action(context.Background()); got != "" {
		t.Fatalf("Action on bare context = %q, want empty", got)
	}
	ctx := WithAction(context.Background(), "user.suspended")
	if got := Action(ctx); got != "user.suspended" {
		t.Fatalf("Action = %q, want user.suspended", got)
	}
	if got := Action(context.Background()); got != "" {
		t.Fatalf("WithAction mutated its parent context: %q", got)
	}
}
