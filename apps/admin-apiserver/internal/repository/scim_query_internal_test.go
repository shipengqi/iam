package repository

import (
	"context"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type scimSQLCapture struct {
	mu      sync.Mutex
	queries []string
}

func (c *scimSQLCapture) LogMode(logger.LogLevel) logger.Interface { return c }
func (c *scimSQLCapture) Info(context.Context, string, ...any)     {}
func (c *scimSQLCapture) Warn(context.Context, string, ...any)     {}
func (c *scimSQLCapture) Error(context.Context, string, ...any)    {}
func (c *scimSQLCapture) Trace(_ context.Context, _ time.Time, fc func() (string, int64), _ error) {
	sql, _ := fc()
	c.mu.Lock()
	c.queries = append(c.queries, sql)
	c.mu.Unlock()
}

func (c *scimSQLCapture) all() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.queries...)
}

func newSCIMDryRunStore(t *testing.T) (*db.Store, *scimSQLCapture) {
	t.Helper()
	capture := &scimSQLCapture{}
	gdb, err := gorm.Open(
		postgres.New(postgres.Config{DSN: "host=127.0.0.1 user=test dbname=test sslmode=disable"}),
		&gorm.Config{
			DryRun:               true,
			DisableAutomaticPing: true,
			Logger:               capture,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return db.New(gdb), capture
}

func TestCompileSCIMUserFilterPushdown(t *testing.T) {
	tests := []struct {
		name       string
		filter     *SCIMFilter
		wantWhere  []string
		wantArgs   []any
		wantExt    bool
		wantResult bool
	}{
		{
			name:       "userName eq lowercases and uses parameter",
			filter:     &SCIMFilter{Attr: "username", Op: "eq", Value: "Alice"},
			wantWhere:  []string{"LOWER(users.username) = ?"},
			wantArgs:   []any{"alice"},
			wantResult: true,
		},
		{
			name:       "externalId requires extension join",
			filter:     &SCIMFilter{Attr: "externalid", Op: "eq", Value: "ext-1"},
			wantWhere:  []string{"COALESCE(e.external_id, '')"},
			wantArgs:   []any{"ext-1"},
			wantExt:    true,
			wantResult: true,
		},
		{
			name:       "groups value is an exists subquery",
			filter:     &SCIMFilter{Attr: "groups.value", Op: "eq", Value: "g1"},
			wantWhere:  []string{"EXISTS", "scim_group_members m", "g.id"},
			wantArgs:   []any{"g1"},
			wantResult: true,
		},
		{
			name:       "active is projected to true/false string",
			filter:     &SCIMFilter{Attr: "active", Op: "eq", Value: "TRUE"},
			wantWhere:  []string{"CASE WHEN users.status = 'active' THEN 'true' ELSE 'false' END"},
			wantArgs:   []any{"true"},
			wantResult: true,
		},
		{
			name: "and/or combine with argument order",
			filter: &SCIMFilter{Logic: "and",
				Left:  &SCIMFilter{Attr: "username", Op: "sw", Value: "Al"},
				Right: &SCIMFilter{Logic: "not", Left: &SCIMFilter{Attr: "emails.value", Op: "co", Value: "x%"}},
			},
			wantWhere:  []string{" AND ", "(NOT ", "LIKE ? ESCAPE"},
			wantArgs:   []any{"al%", "%x\\%%"},
			wantResult: true,
		},
		{
			name:       "derived name attribute falls back",
			filter:     &SCIMFilter{Attr: "name.givenname", Op: "eq", Value: "Alice"},
			wantResult: false,
		},
		{
			name:       "empty eq never matches",
			filter:     &SCIMFilter{Attr: "username", Op: "eq", Value: ""},
			wantWhere:  []string{"1 = 0"},
			wantResult: true,
		},
		{
			name:       "empty ne always matches",
			filter:     &SCIMFilter{Attr: "username", Op: "ne", Value: ""},
			wantWhere:  []string{"1 = 1"},
			wantResult: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			builder := &scimSQLBuilder{}
			where, args, ok := compileSCIMFilter(tt.filter, builder.userLeaf)
			if ok != tt.wantResult {
				t.Fatalf("supported = %v, want %v", ok, tt.wantResult)
			}
			if !ok {
				return
			}
			if builder.needsUserExt != tt.wantExt {
				t.Fatalf("needsUserExt = %v, want %v", builder.needsUserExt, tt.wantExt)
			}
			for _, want := range tt.wantWhere {
				if !strings.Contains(where, want) {
					t.Fatalf("where %q missing %q", where, want)
				}
			}
			if !reflect.DeepEqual(args, tt.wantArgs) {
				t.Fatalf("args = %#v, want %#v", args, tt.wantArgs)
			}
		})
	}
}

func TestCompileSCIMSortPushdown(t *testing.T) {
	builder := &scimSQLBuilder{}
	order, ok := builder.userOrderBy("userName", "desc")
	if !ok || !strings.Contains(order, "LOWER(COALESCE(users.username, '')) DESC, users.id DESC") {
		t.Fatalf("user order = %q, ok=%v", order, ok)
	}
	if builder.needsUserExt {
		t.Fatal("username sort must not require ext join")
	}
	if _, ok := builder.userOrderBy("externalId", "asc"); !ok || !builder.needsUserExt {
		t.Fatalf("externalId sort should be supported and require ext join, ok=%v needsExt=%v", ok, builder.needsUserExt)
	}
	if _, ok := builder.userOrderBy("name.givenName", "asc"); ok {
		t.Fatal("derived name sort must fall back")
	}
	if order, ok := builder.userOrderBy("", ""); !ok || !strings.Contains(order, "users.created_at DESC") {
		t.Fatalf("default order = %q, ok=%v", order, ok)
	}
	groupBuilder := &scimSQLBuilder{}
	if order, ok := groupBuilder.groupOrderBy("members.value", "asc"); !ok || !strings.Contains(order, "scim_group_members m") {
		t.Fatalf("group members sort = %q, ok=%v", order, ok)
	}
}

func TestQuerySCIMUsersPushesDownCountSortAndPage(t *testing.T) {
	store, capture := newSCIMDryRunStore(t)
	repo := NewGormUserRepository(store)
	tenantCtx := domain.WithTenant(context.Background(), "t_scim")
	_, supported, err := repo.QuerySCIMUsers(tenantCtx, SCIMListQuery{
		Filter:    &SCIMFilter{Attr: "externalid", Op: "eq", Value: "ext-1"},
		SortBy:    "username",
		SortOrder: "desc",
		Offset:    10,
		Limit:     5,
	})
	if err != nil || !supported {
		t.Fatalf("query supported=%v err=%v", supported, err)
	}
	queries := capture.all()
	if len(queries) != 2 {
		t.Fatalf("expected count + page queries, got %d: %v", len(queries), queries)
	}
	countSQL, pageSQL := queries[0], queries[1]
	for _, want := range []string{"count(*)", "users.tenant_id =", `"users"."deleted_at" IS NULL`, "LEFT JOIN scim_user_ext e", "LOWER(COALESCE(e.external_id, '')) ="} {
		if !strings.Contains(countSQL, want) {
			t.Fatalf("count SQL %q missing %q", countSQL, want)
		}
	}
	for _, want := range []string{"SELECT users.*", "ORDER BY LOWER(COALESCE(users.username, '')) DESC, users.id DESC", "LIMIT", "OFFSET"} {
		if !strings.Contains(pageSQL, want) {
			t.Fatalf("page SQL %q missing %q", pageSQL, want)
		}
	}
}

func TestQuerySCIMUsersUnsupportedIssuesNoSQL(t *testing.T) {
	store, capture := newSCIMDryRunStore(t)
	repo := NewGormUserRepository(store)
	_, supported, err := repo.QuerySCIMUsers(domain.WithTenant(context.Background(), "t_scim"), SCIMListQuery{
		Filter: &SCIMFilter{Attr: "name.givenname", Op: "eq", Value: "Alice"},
		Limit:  10,
	})
	if err != nil || supported {
		t.Fatalf("unsupported filter supported=%v err=%v", supported, err)
	}
	if len(capture.all()) != 0 {
		t.Fatalf("unsupported filter must not issue SQL, got %v", capture.all())
	}
}
