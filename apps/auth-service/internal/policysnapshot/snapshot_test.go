package policysnapshot_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/policysnapshot"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/rbac"
)

type fakeChecker struct {
	allow     bool
	err       error
	checkCall int
	roleCall  int
	loads     int
	invalTID  string

	// lastTenant / lastTenantErr 记录下层实际看到的 context，
	// 用于证明 Snapshot 在可信边界完成了租户绑定，而不是依赖调用者预先 WithTenant。
	lastTenant    string
	lastTenantErr error
	lastCtx       context.Context
}

func (f *fakeChecker) record(ctx context.Context) {
	f.lastTenant, f.lastTenantErr = db.ResolveTenant(ctx)
	f.lastCtx = ctx
}

func (f *fakeChecker) CheckWithAttributes(ctx context.Context, _, _, _, _, _ string, _ map[string]any) (bool, error) {
	f.checkCall++
	f.record(ctx)
	return f.allow, f.err
}

func (f *fakeChecker) Evaluate(ctx context.Context, _, _, _, _, _ string, _ map[string]any) (rbac.Decision, error) {
	f.checkCall++
	f.record(ctx)
	if f.err != nil {
		return rbac.Decision{}, f.err
	}
	return rbac.Decision{Allowed: f.allow, Version: 7}, nil
}

func (f *fakeChecker) PermissionsForSubject(ctx context.Context, _, _ string) ([]string, error) {
	f.record(ctx)
	if f.err != nil {
		return nil, f.err
	}
	return []string{"orders:read"}, nil
}

func (f *fakeChecker) AllRolesForSubject(ctx context.Context, _, _ string) ([]string, error) {
	f.roleCall++
	f.record(ctx)
	return []string{"superadmin"}, f.err
}

func (f *fakeChecker) EnsureLoaded(ctx context.Context, _ string) error {
	f.loads++
	f.record(ctx)
	return f.err
}
func (f *fakeChecker) LoadedTenants() []string    { return []string{"t1"} }
func (f *fakeChecker) Invalidate(tenantID string) { f.invalTID = tenantID }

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

// TestEvaluateUsesDeclaredChecker 守护 C3：Evaluate 是 Checker interface 的一部分，
// 决策与版本直接来自同一 adapter，不再有匿名断言与旧版本贴标签的第二条路径。
func TestEvaluateUsesDeclaredChecker(t *testing.T) {
	fake := &fakeChecker{allow: true}
	snap := policysnapshot.New(fake)
	decision, err := snap.Evaluate(context.Background(), "t1", "u1", "", "/r", "get", nil)
	if err != nil || !decision.Allowed || decision.Version != 7 {
		t.Fatalf("decision = %+v, err = %v", decision, err)
	}
	if fake.checkCall != 1 {
		t.Fatalf("evaluate calls = %d, want 1", fake.checkCall)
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

// TestSnapshotBindsTenantAtTrustedBoundary 覆盖三种 context 输入：
// 缺失时绑定、相同租户复用、不同租户拒绝。Snapshot 是所有生产入口
// （启动预热、RPC、定时对账、MQ 回调）共同经过的编排边界。
func TestSnapshotBindsTenantAtTrustedBoundary(t *testing.T) {
	cases := []struct {
		name      string
		ctx       context.Context
		wantErr   bool
		wantReuse bool
	}{
		{name: "missing", ctx: context.Background()},
		{name: "matching", ctx: domain.WithTenant(context.Background(), "t1"), wantReuse: true},
		{name: "conflicting", ctx: domain.WithTenant(context.Background(), "t2"), wantErr: true},
	}

	methods := []struct {
		name  string
		calls func(f *fakeChecker, snap *policysnapshot.Snapshot, ctx context.Context) error
		count func(f *fakeChecker) int
	}{
		{
			name: "WarmUp",
			calls: func(f *fakeChecker, s *policysnapshot.Snapshot, ctx context.Context) error {
				return s.WarmUp(ctx, []string{"t1"})
			},
			count: func(f *fakeChecker) int { return f.loads },
		},
		{
			name: "EnsureLoaded",
			calls: func(f *fakeChecker, s *policysnapshot.Snapshot, ctx context.Context) error {
				return s.EnsureLoaded(ctx, "t1")
			},
			count: func(f *fakeChecker) int { return f.loads },
		},
		{
			name: "Check",
			calls: func(f *fakeChecker, s *policysnapshot.Snapshot, ctx context.Context) error {
				_, err := s.Check(ctx, "t1", "u1", "", "/r", "get", nil)
				return err
			},
			count: func(f *fakeChecker) int { return f.checkCall },
		},
		{
			name: "RolesFor",
			calls: func(f *fakeChecker, s *policysnapshot.Snapshot, ctx context.Context) error {
				_, err := s.RolesFor(ctx, "t1", "u1")
				return err
			},
			count: func(f *fakeChecker) int { return f.roleCall },
		},
		{
			name: "Evaluate",
			calls: func(f *fakeChecker, s *policysnapshot.Snapshot, ctx context.Context) error {
				_, err := s.Evaluate(ctx, "t1", "u1", "", "/r", "get", nil)
				return err
			},
			count: func(f *fakeChecker) int { return f.checkCall },
		},
	}

	for _, tc := range cases {
		for _, method := range methods {
			t.Run(tc.name+"/"+method.name, func(t *testing.T) {
				fake := &fakeChecker{allow: true}
				snap := policysnapshot.New(fake)
				err := method.calls(fake, snap, tc.ctx)
				if tc.wantErr {
					if err == nil {
						t.Fatal("conflicting tenant must be rejected")
					}
					if got := method.count(fake); got != 0 {
						t.Fatalf("lower layer must not run on conflict, calls = %d", got)
					}
					return
				}
				if err != nil {
					t.Fatalf("%s with %s context: %v", method.name, tc.name, err)
				}
				if got := method.count(fake); got != 1 {
					t.Fatalf("%s calls = %d, want 1", method.name, got)
				}
				if fake.lastTenantErr != nil || fake.lastTenant != "t1" {
					t.Fatalf("lower layer tenant = %q / %v, want t1", fake.lastTenant, fake.lastTenantErr)
				}
				if tc.wantReuse && fake.lastCtx != tc.ctx {
					t.Fatal("matching context must be reused unchanged")
				}
			})
		}
	}
}

// TestWarmUpWrapsTenantMismatch 启动预热对冲突租户保留原因，便于日志定位。
func TestWarmUpWrapsTenantMismatch(t *testing.T) {
	fake := &fakeChecker{}
	snap := policysnapshot.New(fake)
	ctx := domain.WithTenant(context.Background(), "t2")
	err := snap.WarmUp(ctx, []string{"t1"})
	if !errors.Is(err, db.ErrTenantMismatch) {
		t.Fatalf("warmup conflict error = %v, want tenant mismatch", err)
	}
	if !strings.Contains(err.Error(), "t1") {
		t.Fatalf("warmup error must name tenant, got %v", err)
	}
}
