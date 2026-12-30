package uow_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/uow"
)

// TestR18TenantLockIsConditional pins which transactions still take the tenant
// authority row lock: policy changes, conditional changes, serialized
// operations, operation receipts, and nested policy changes. Plain audit-only
// writes must not lock the row.
func TestR18TenantLockIsConditional(t *testing.T) {
	ctx := domain.WithUser(domain.WithTenant(context.Background(), "t_1"), "u_admin")
	tests := []struct {
		name      string
		run       func(t *testing.T, unit *uow.Store, ctx context.Context)
		wantLocks int
	}{
		{
			name: "record does not lock",
			run: func(t *testing.T, unit *uow.Store, ctx context.Context) {
				if err := unit.Record(ctx, "r18.record", []string{"x"}, func(context.Context) error { return nil }); err != nil {
					t.Fatal(err)
				}
			},
			wantLocks: 0,
		},
		{
			name: "non-policy execute does not lock",
			run: func(t *testing.T, unit *uow.Store, ctx context.Context) {
				if _, err := unit.Execute(ctx, uow.Request{Action: "r18.execute"}, func(context.Context) (json.RawMessage, error) {
					return nil, nil
				}); err != nil {
					t.Fatal(err)
				}
			},
			wantLocks: 0,
		},
		{
			name: "policy change locks",
			run: func(t *testing.T, unit *uow.Store, ctx context.Context) {
				if err := unit.Change(ctx, "r18.change", []string{"x"}, func(context.Context) error { return nil }); err != nil {
					t.Fatal(err)
				}
			},
			wantLocks: 1,
		},
		{
			name: "serialize flag locks",
			run: func(t *testing.T, unit *uow.Store, ctx context.Context) {
				if _, err := unit.Execute(ctx, uow.Request{Action: "r18.serialize", Serialize: true}, func(context.Context) (json.RawMessage, error) {
					return nil, nil
				}); err != nil {
					t.Fatal(err)
				}
			},
			wantLocks: 1,
		},
		{
			name: "execute when locks",
			run: func(t *testing.T, unit *uow.Store, ctx context.Context) {
				if _, err := unit.ExecuteWhen(ctx, uow.Request{Action: "r18.when"}, func(context.Context) (bool, json.RawMessage, error) {
					return true, nil, nil
				}); err != nil {
					t.Fatal(err)
				}
			},
			wantLocks: 1,
		},
		{
			name: "operation id locks even without policy",
			run: func(t *testing.T, unit *uow.Store, ctx context.Context) {
				if _, err := unit.Execute(ctx, uow.Request{
					Action: "r18.op", OperationID: "op-1", Input: json.RawMessage(`{}`),
				}, func(context.Context) (json.RawMessage, error) {
					return json.RawMessage(`{"ok":true}`), nil
				}); err != nil {
					t.Fatal(err)
				}
			},
			wantLocks: 1,
		},
		{
			name: "nested change acquires missing lock",
			run: func(t *testing.T, unit *uow.Store, ctx context.Context) {
				if err := unit.Record(ctx, "r18.outer", []string{"x"}, func(txctx context.Context) error {
					return unit.Change(txctx, "r18.inner", []string{"y"}, func(context.Context) error { return nil })
				}); err != nil {
					t.Fatal(err)
				}
			},
			wantLocks: 1,
		},
		{
			name: "nested change reuses outer lock",
			run: func(t *testing.T, unit *uow.Store, ctx context.Context) {
				if err := unit.Change(ctx, "r18.outer", []string{"x"}, func(txctx context.Context) error {
					return unit.Change(txctx, "r18.inner", []string{"y"}, func(context.Context) error { return nil })
				}); err != nil {
					t.Fatal(err)
				}
			},
			wantLocks: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, state := newFakeUowStore(t, 3)
			unit := uow.New(store)
			tt.run(t, unit, ctx)
			if state.tenantLocks != tt.wantLocks {
				t.Fatalf("tenant FOR UPDATE queries = %d, want %d", state.tenantLocks, tt.wantLocks)
			}
		})
	}
}
