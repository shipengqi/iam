package credentialstate_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/authoritative"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/schema"
)

type fakeDialector struct{ gorm.Dialector }

func (fakeDialector) Name() string                    { return "fake" }
func (fakeDialector) Initialize(*gorm.DB) error       { return nil }
func (fakeDialector) Migrator(*gorm.DB) gorm.Migrator { return nil }
func (fakeDialector) DataTypeOf(*schema.Field) string { return "text" }
func (fakeDialector) DefaultValueOf(*schema.Field) clause.Expression {
	return clause.Expr{SQL: "NULL"}
}
func (fakeDialector) BindVarTo(w clause.Writer, _ *gorm.Statement, _ interface{}) { w.WriteByte('?') }
func (fakeDialector) QuoteTo(w clause.Writer, str string) {
	w.WriteByte('"')
	w.WriteString(str)
	w.WriteByte('"')
}
func (fakeDialector) Explain(sql string, _ ...interface{}) string { return sql }

func newDryStore(t *testing.T) *credentialstate.Store {
	t.Helper()
	gormDB, err := gorm.Open(fakeDialector{}, &gorm.Config{DryRun: true})
	if err != nil {
		t.Fatalf("open dry-run db: %v", err)
	}
	return credentialstate.New(db.New(gormDB))
}

func isUnavailable503(err error) bool {
	var api *response.APIError
	if !errors.As(err, &api) {
		return false
	}
	return api.HTTPStatus == http.StatusServiceUnavailable && api.Code == response.CodeStateUnavailable
}

// 业务结果（账号不存在 / 代际不匹配 / 上下文绑定错误）绝不能误报为 503。
func TestCheckBusinessResultsAreNotUnavailable(t *testing.T) {
	store := newDryStore(t)
	ctx := domain.WithTenant(context.Background(), "t1")
	cases := []struct {
		name    string
		ctx     context.Context
		tid     string
		uid     string
		version int64
		want    error
	}{
		{"empty tenant", ctx, "", "u1", 1, credentialstate.ErrInvalid},
		{"empty user", ctx, "t1", "", 1, credentialstate.ErrInvalid},
		{"non-positive generation", ctx, "t1", "u1", 0, credentialstate.ErrInvalid},
		{"cross-tenant bind rejected", ctx, "t2", "u1", 1, db.ErrTenantMismatch},
		// dry-run 查询不返回行：账号不可认证仍是业务结果。
		{"account not found in dry db", ctx, "t1", "u1", 1, credentialstate.ErrInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := store.Check(tc.ctx, tc.tid, tc.uid, tc.version)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Check = %v, want %v", err, tc.want)
			}
			if isUnavailable503(err) {
				t.Fatalf("business result must not be 503: %v", err)
			}
		})
	}
}

// Snapshot 与 Check 共享同一组业务结果/跨租户语义：调用方复用它比较多个会话代际时
// 不能把缺失账号误报为 503，也不能忽略租户绑定冲突。
func TestSnapshotValidationAndBusinessResults(t *testing.T) {
	store := newDryStore(t)
	ctx := domain.WithTenant(context.Background(), "t1")
	if _, err := store.Snapshot(ctx, "", "u1"); !errors.Is(err, credentialstate.ErrInvalid) {
		t.Fatalf("Snapshot empty tenant = %v, want ErrInvalid", err)
	}
	if _, err := store.Snapshot(ctx, "t1", ""); !errors.Is(err, credentialstate.ErrInvalid) {
		t.Fatalf("Snapshot empty user = %v, want ErrInvalid", err)
	}
	if _, err := store.Snapshot(ctx, "t1", "u1"); !errors.Is(err, credentialstate.ErrInvalid) {
		t.Fatalf("Snapshot missing user = %v, want ErrInvalid", err)
	} else if isUnavailable503(err) {
		t.Fatalf("business result must not be 503: %v", err)
	}
	if _, err := store.Snapshot(ctx, "t2", "u1"); !errors.Is(err, db.ErrTenantMismatch) {
		t.Fatalf("Snapshot cross-tenant = %v, want db.ErrTenantMismatch", err)
	} else if isUnavailable503(err) {
		t.Fatalf("bind error must not be 503: %v", err)
	}
}

// Bump 的 RowsAffected==0（dry-run 即 0 行）是账号不存在，不是基础设施故障。
func TestBumpRowsAffectedZeroIsBusinessResult(t *testing.T) {
	store := newDryStore(t)
	ctx := domain.WithTenant(context.Background(), "t1")
	err := store.Bump(ctx, "t1", "u1")
	if !errors.Is(err, credentialstate.ErrAccountNotFound) {
		t.Fatalf("Bump = %v, want ErrAccountNotFound", err)
	}
	if isUnavailable503(err) {
		t.Fatalf("missing user account must not be 503: %v", err)
	}
}

func TestBumpCrossTenantBindErrorReturnedAsIs(t *testing.T) {
	store := newDryStore(t)
	ctx := domain.WithTenant(context.Background(), "t1")
	err := store.Bump(ctx, "t2", "u1")
	if !errors.Is(err, db.ErrTenantMismatch) {
		t.Fatalf("Bump = %v, want db.ErrTenantMismatch", err)
	}
	if isUnavailable503(err) {
		t.Fatalf("bind error must not be rewritten as 503: %v", err)
	}
}

// 唯一保留的 503 路径共用 authoritative seam，step 可断言。
func TestBumpValidationUsesSharedFailClosedSeam(t *testing.T) {
	store := newDryStore(t)
	ctx := domain.WithTenant(context.Background(), "t1")
	cases := []struct {
		name, tid, uid string
	}{
		{"missing tenant", "", "u1"},
		{"missing user", "t1", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := store.Bump(ctx, tc.tid, tc.uid)
			api, ok := err.(*response.APIError)
			if !ok {
				t.Fatalf("error must be exact *response.APIError, got %T", err)
			}
			if api.HTTPStatus != http.StatusServiceUnavailable || api.Code != response.CodeStateUnavailable {
				t.Fatalf("want 503/%s, got %d/%s", response.CodeStateUnavailable, api.HTTPStatus, api.Code)
			}
			details, ok := api.Details.(map[string]any)
			if !ok || details["step"] != "validate" || details["domain"] != "credential_state" {
				t.Fatalf("details = %v, want step=validate domain=credential_state", api.Details)
			}
			if !errors.Is(err, authoritative.ErrUnavailable) {
				t.Fatalf("error must wrap authoritative.ErrUnavailable: %v", err)
			}
		})
	}
}
