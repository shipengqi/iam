package passwordhistory_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/passwordhistory"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestRejectsCurrentAndRecentPasswords(t *testing.T) {
	h := passwordhistory.New(passwordhistory.NewMemoryStore())
	ctx := context.Background()
	const tenant, user = "t1", "u1"

	old1, _ := passwordhash.Default().Hash("OldPassword1")
	old2, _ := passwordhash.Default().Hash("OldPassword2")
	current, _ := passwordhash.Default().Hash("CurrentPassword3")
	for _, hash := range []string{old2, old1} {
		if err := h.Record(ctx, tenant, user, hash, 5); err != nil {
			t.Fatal(err)
		}
	}
	for _, password := range []string{"CurrentPassword3", "OldPassword2", "OldPassword1"} {
		err := h.RejectReuse(ctx, tenant, user, current, password, 5)
		var apiErr *response.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation {
			t.Fatalf("expected reuse rejection for %q, got %v", password, err)
		}
	}
	if err := h.RejectReuse(ctx, tenant, user, current, "BrandNewPassword4", 5); err != nil {
		t.Fatalf("new password rejected: %v", err)
	}
}

func TestHistoryCountZeroIsExplicitlyDisabled(t *testing.T) {
	store := passwordhistory.NewMemoryStore()
	h := passwordhistory.New(store)
	ctx := context.Background()
	hash, _ := passwordhash.Default().Hash("SamePassword")
	if err := h.RejectReuse(ctx, "t1", "u1", hash, "SamePassword", 0); err != nil {
		t.Fatalf("explicit zero must disable history: %v", err)
	}
	if err := h.Record(ctx, "t1", "u1", hash, 0); err != nil {
		t.Fatal(err)
	}
	rows, err := store.List(ctx, "t1", "u1", 10)
	if err != nil || len(rows) != 0 {
		t.Fatalf("disabled history wrote rows: %v, %v", rows, err)
	}
}

func TestAlgorithmOf(t *testing.T) {
	if got := passwordhistory.AlgorithmOf("$iam-argon2id$m=8192,t=1,p=1,l=32$abc$def"); got != passwordhash.AlgorithmArgon2id {
		t.Fatalf("algorithm = %q", got)
	}
	if got := passwordhistory.AlgorithmOf("$iam-sha256$abc"); got != "sha256-bcrypt" {
		t.Fatalf("algorithm = %q", got)
	}
	if got := passwordhistory.AlgorithmOf("$2a$12$abc"); got != "legacy-bcrypt" {
		t.Fatalf("algorithm = %q", got)
	}
}
