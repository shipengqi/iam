package scim

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// allOnlySource 隐藏 pageSource 能力，强制 queryLister 走全量扫描回退路径，
// 用作 SQL 下推语义的对照实现。
type allOnlySource struct{ inner Source }

func (s allOnlySource) All(ctx context.Context) ([]any, error) { return s.inner.All(ctx) }

// TestSCIMQueryPushdownMatchesFallbackIntegration 在真实 PG/MySQL 上对同一份
// 夹具比较 SQL 下推与全量回退的 totalResults、排序、过滤与分页结果。
func TestSCIMQueryPushdownMatchesFallbackIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_PG_DSN")
	if dsn == "" {
		dsn = os.Getenv("E2E_DB_DSN")
	}
	if dsn == "" {
		t.Skip("TEST_PG_DSN not set")
	}
	driver := os.Getenv("TEST_DB_DRIVER")
	if driver == "" {
		driver = "postgres"
	}
	gdb, err := db.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	const tenantID = "t_scim_pushdown_int"
	const (
		uPrefix = "u_push_"
		gPrefix = "g_push_"
	)
	cleanup := func() {
		_ = gdb.Exec(`DELETE FROM scim_group_members WHERE group_id LIKE ? OR member_id LIKE ?`, gPrefix+"%", uPrefix+"%").Error
		_ = gdb.Exec(`DELETE FROM scim_groups WHERE id LIKE ?`, gPrefix+"%").Error
		_ = gdb.Exec(`DELETE FROM scim_user_ext WHERE user_id LIKE ?`, uPrefix+"%").Error
		_ = gdb.Exec(`DELETE FROM users WHERE id LIKE ?`, uPrefix+"%").Error
		_ = gdb.Exec(`DELETE FROM tenants WHERE id = ?`, tenantID).Error
	}
	cleanup()
	defer cleanup()

	now := time.Now().UTC().Truncate(time.Second)
	tenant := domain.Tenant{
		ID: tenantID, Code: "scim_pushdown_int", Name: "SCIM Pushdown Integration", Status: domain.AccountActive,
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", CreatedAt: now, UpdatedAt: now,
	}
	if err := gdb.Create(&tenant).Error; err != nil {
		t.Fatal(err)
	}
	// 24 个用户：混合大小写、空邮箱/手机、active/suspended、带/不带 externalId。
	for i := 0; i < 24; i++ {
		id := fmt.Sprintf("%s%02d", uPrefix, i)
		username := fmt.Sprintf("User%02d", i)
		email := fmt.Sprintf("user%02d@example.com", i)
		phone := fmt.Sprintf("1380000%04d", i)
		if i%7 == 0 {
			email = ""
		}
		if i%5 == 0 {
			phone = ""
		}
		status := domain.AccountActive
		if i%4 == 3 {
			status = domain.AccountSuspended
		}
		created := now.Add(-time.Duration(i) * time.Minute)
		u := domain.User{
			ID: id, TenantID: tenantID, Username: username, Email: email, Phone: phone,
			DisplayName: fmt.Sprintf("Push User %02d", i), Status: status,
			PasswordHash: "hash", Version: 1, CredentialVersion: 1,
			CreatedAt: created, UpdatedAt: created,
		}
		if err := gdb.Create(&u).Error; err != nil {
			t.Fatalf("seed user %s: %v", id, err)
		}
		if i%2 == 0 {
			extID := fmt.Sprintf("ext-push-%02d", i)
			ext := domain.SCIMUserExt{TenantID: tenantID, UserID: id, ExternalID: &extID, CreatedAt: created, UpdatedAt: created}
			if i%6 == 0 {
				ext.DeletedAt = gorm.DeletedAt{Time: created, Valid: true}
			}
			if err := gdb.Create(&ext).Error; err != nil {
				t.Fatalf("seed ext %s: %v", id, err)
			}
		}
	}
	groups := []struct {
		id      string
		name    string
		created time.Time
	}{
		{gPrefix + "eng", "Engineering", now.Add(-3 * time.Minute)},
		{gPrefix + "platform", "Platform", now.Add(-2 * time.Minute)},
		{gPrefix + "empty", "Empty", now.Add(-1 * time.Minute)},
	}
	for _, g := range groups {
		row := domain.SCIMGroup{ID: g.id, TenantID: tenantID, DisplayName: g.name, Version: 1, CreatedAt: g.created, UpdatedAt: g.created}
		if err := gdb.Create(&row).Error; err != nil {
			t.Fatalf("seed group %s: %v", g.id, err)
		}
	}
	members := []domain.SCIMGroupMember{
		{TenantID: tenantID, GroupID: gPrefix + "eng", MemberID: uPrefix + "00", MemberType: "User"},
		{TenantID: tenantID, GroupID: gPrefix + "eng", MemberID: uPrefix + "01", MemberType: "User"},
		{TenantID: tenantID, GroupID: gPrefix + "eng", MemberID: gPrefix + "platform", MemberType: "Group"},
		{TenantID: tenantID, GroupID: gPrefix + "platform", MemberID: uPrefix + "01", MemberType: "User"},
	}
	for _, m := range members {
		if err := gdb.Create(&m).Error; err != nil {
			t.Fatalf("seed member %+v: %v", m, err)
		}
	}

	store := db.New(gdb)
	userRepo := repository.NewGormUserRepository(store)
	orgRepo := repository.NewGormOrgRepository(store)
	userSvc := service.NewUserService(testsupport.UserServiceDeps(
		userRepo, orgRepo, protocolTenantPolicies{}, testsupport.NewMemberStore(userRepo),
	))
	prov := userSvc.SCIMProvisioner(repository.NewGormSCIMGroupRepository(store), repository.NewGormSCIMUserExtRepository(store))
	ctx := domain.WithTenant(context.Background(), tenantID)

	userSrc := &userSource{provisioner: prov}
	groupSrc := &groupSource{provisioner: prov}
	compare := func(name string, pushdown, fallback Lister, cases []Criteria) {
		t.Helper()
		for _, criteria := range cases {
			got, gotErr := pushdown.List(ctx, criteria)
			want, wantErr := fallback.List(ctx, criteria)
			if (gotErr != nil) != (wantErr != nil) {
				t.Fatalf("%s %+v: pushdown err=%v fallback err=%v", name, criteria, gotErr, wantErr)
			}
			if gotErr != nil {
				continue
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s %+v:\n pushdown=%+v\n fallback=%+v", name, criteria, got, want)
			}
		}
	}
	compare("users", NewLister(userSrc), NewLister(allOnlySource{userSrc}), []Criteria{
		{StartIndex: 1, Count: 5},
		{StartIndex: 3, Count: 4},
		{Filter: `userName eq "User01"`, StartIndex: 1, Count: 10},
		{Filter: `userName eq "USER01"`, StartIndex: 1, Count: 10},
		{Filter: `userName co "ser0"`, StartIndex: 1, Count: 10},
		{Filter: `userName sw "user"`, StartIndex: 1, Count: 10},
		{Filter: `userName ew "01"`, StartIndex: 1, Count: 10},
		{Filter: `userName ne "user01"`, StartIndex: 1, Count: 50},
		{Filter: `userName eq ""`, StartIndex: 1, Count: 10},
		{Filter: `userName ne ""`, StartIndex: 1, Count: 50},
		{Filter: `active eq true`, StartIndex: 1, Count: 50},
		{Filter: `active eq false`, StartIndex: 1, Count: 50},
		{Filter: `active ne true`, StartIndex: 1, Count: 50},
		{Filter: `emails.value eq "user01@example.com"`, StartIndex: 1, Count: 10},
		{Filter: `emails.value pr`, StartIndex: 1, Count: 50},
		{Filter: `phoneNumbers.value sw "138"`, StartIndex: 1, Count: 50},
		{Filter: `externalId eq "ext-push-02"`, StartIndex: 1, Count: 10},
		{Filter: `externalId pr`, StartIndex: 1, Count: 50},
		{Filter: `externalId ne "ext-push-02"`, StartIndex: 1, Count: 50},
		{Filter: `groups.value eq "` + gPrefix + `eng"`, StartIndex: 1, Count: 10},
		{Filter: `groups.value pr`, StartIndex: 1, Count: 50},
		{Filter: `groups.display co "engine"`, StartIndex: 1, Count: 10},
		{Filter: `(userName sw "user") and (active eq true)`, StartIndex: 1, Count: 50},
		{Filter: `not (externalId pr)`, StartIndex: 1, Count: 50},
		{Filter: `name.givenName eq "Push"`, StartIndex: 1, Count: 10},
		{SortBy: "userName", SortOrder: "asc", StartIndex: 2, Count: 5},
		{SortBy: "userName", SortOrder: "desc", StartIndex: 2, Count: 5},
		{SortBy: "displayName", SortOrder: "asc", StartIndex: 1, Count: 50},
		{SortBy: "active", SortOrder: "desc", StartIndex: 1, Count: 50},
		{SortBy: "externalId", SortOrder: "asc", StartIndex: 1, Count: 50},
		{SortBy: "emails.value", SortOrder: "desc", StartIndex: 1, Count: 50},
		{SortBy: "groups.value", SortOrder: "asc", StartIndex: 1, Count: 50},
		{Filter: `active eq true`, SortBy: "userName", SortOrder: "desc", StartIndex: 4, Count: 3},
	})
	compare("groups", NewLister(groupSrc), NewLister(allOnlySource{groupSrc}), []Criteria{
		{StartIndex: 1, Count: 10},
		{Filter: `displayName eq "engineering"`, StartIndex: 1, Count: 10},
		{Filter: `displayName co "plat"`, StartIndex: 1, Count: 10},
		{Filter: `externalId pr`, StartIndex: 1, Count: 10},
		{Filter: `members.value eq "` + uPrefix + `00"`, StartIndex: 1, Count: 10},
		{Filter: `members.type eq "user"`, StartIndex: 1, Count: 10},
		{Filter: `members.display eq "push user 01"`, StartIndex: 1, Count: 10},
		{Filter: `members.display pr`, StartIndex: 1, Count: 10},
		{Filter: `members.display ne "push user 01"`, StartIndex: 1, Count: 10},
		{Filter: `not (members.value eq "` + uPrefix + `01")`, StartIndex: 1, Count: 10},
		{SortBy: "displayName", SortOrder: "desc", StartIndex: 2, Count: 2},
		{SortBy: "members.value", SortOrder: "asc", StartIndex: 1, Count: 10},
	})
}
