package policysnapshot_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/policysnapshot"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type fakeChecker struct {
	allow     bool
	err       error
	checkCall int
	roleCall  int
	invalTID  string
}

func (f *fakeChecker) CheckWithAttributes(_ context.Context, _, _, _, _, _ string, _ map[string]any) (bool, error) {
	f.checkCall++
	return f.allow, f.err
}

func (f *fakeChecker) AllRolesForSubject(context.Context, string, string) ([]string, error) {
	f.roleCall++
	return []string{"superadmin"}, f.err
}

func (f *fakeChecker) EnsureLoaded(context.Context, string) error { return f.err }
func (f *fakeChecker) LoadedTenants() []string                    { return []string{"t1"} }
func (f *fakeChecker) Invalidate(tenantID string)                 { f.invalTID = tenantID }

func isUnavailable(err error) bool {
	apiErr, ok := err.(*response.APIError)
	return ok && apiErr.Code == response.CodeStateUnavailable
}

func TestCheckPassesAttrsThrough(t *testing.T) {
	fake := &fakeChecker{allow: true}
	snap := policysnapshot.New(fake)
	attrs := map[string]any{"request.path": "/api/v1/orgs", "env.remote_ip": "1.2.3.4"}
	allowed, err := snap.Check(context.Background(), "t1", "u1", "o1", "/api/v1/orgs", "get", attrs)
	if err != nil || !allowed {
		t.Fatalf("check = %v, %v", allowed, err)
	}
	if fake.checkCall != 1 {
		t.Fatalf("check calls = %d", fake.checkCall)
	}
}

func TestCheckFailClosedOnError(t *testing.T) {
	fake := &fakeChecker{err: errors.New("policy table unavailable")}
	snap := policysnapshot.New(fake)
	allowed, err := snap.Check(context.Background(), "t1", "u1", "", "/api/v1/orgs", "get", nil)
	if allowed || !isUnavailable(err) {
		t.Fatalf("check must fail closed, got %v / %v", allowed, err)
	}
	apiErr := err.(*response.APIError)
	if apiErr.Details != nil {
		t.Fatalf("must not leak underlying error: %v", apiErr.Details)
	}
}

func TestCheckRejectsMissingParams(t *testing.T) {
	snap := policysnapshot.New(&fakeChecker{allow: true})
	for _, tc := range []struct{ tenant, subject, resource, action string }{
		{"", "u1", "/r", "get"},
		{"t1", "", "/r", "get"},
		{"t1", "u1", "", "get"},
		{"t1", "u1", "/r", ""},
	} {
		allowed, err := snap.Check(context.Background(), tc.tenant, tc.subject, "", tc.resource, tc.action, nil)
		if allowed || !isUnavailable(err) {
			t.Fatalf("params %+v must fail closed, got %v / %v", tc, allowed, err)
		}
	}
}

func TestInvalidateDelegates(t *testing.T) {
	fake := &fakeChecker{}
	snap := policysnapshot.New(fake)
	snap.Invalidate("t1")
	if fake.invalTID != "t1" {
		t.Fatalf("invalidated tenant = %q, want t1", fake.invalTID)
	}
}

func TestNewRejectsNilChecker(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("nil checker must panic at construction")
		}
	}()
	policysnapshot.New(nil)
}
