package repository_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/uow"
)

// TestE1RealDependencies checks the E1 management writes against a real migrated
// SQL database: single-identifier creation, all-or-nothing user+membership,
// operation replay and runtime client registration. It must run with
// B1_DB_DSN / B1_DB_DRIVER set on both PostgreSQL and MySQL verification DBs.
func TestE1RealDependencies(t *testing.T) {
	gdb, ctx, tid, _ := dbtest.New(t)
	store := db.New(gdb)
	userRepo := repository.NewGormUserRepository(store)
	orgRepo := repository.NewGormOrgRepository(store)
	appRepo := repository.NewGormAppRepository(store)
	scopes := datascope.New(store)
	members := repository.NewGormMemberRepository(store)
	deps := testsupport.UserServiceDeps(userRepo, orgRepo,
		service.NewTenantService(repository.NewGormTenantRepository(store)), members)
	deps.AssignmentScope = scopes
	deps.Transaction = testsupport.StoreTransaction{Store: store}
	userSvc := service.NewUserService(deps)
	appSvc := service.NewAppService(appRepo)

	// O06: two email-only and two phone-only accounts in sequence.
	for i := 1; i <= 2; i++ {
		email := "e1-email-" + tid + "-" + string(rune('a'+i)) + "@example.test"
		if _, err := userSvc.Create(ctx, service.UserCreateInput{
			Email: strings.ToUpper(email), Password: "Passw0rd!e1", DisplayName: "email only",
		}); err != nil {
			t.Fatalf("create email-only user %d: %v", i, err)
		}
	}
	for i := 1; i <= 2; i++ {
		phone := fmt.Sprintf("+8617%011d", time.Now().UnixNano()%100000000000+int64(i))
		if _, err := userSvc.Create(ctx, service.UserCreateInput{
			Phone: phone, Password: "Passw0rd!e1", DisplayName: "phone only",
		}); err != nil {
			t.Fatalf("create phone-only user %d: %v", i, err)
		}
	}

	// P1-10: a missing org rejects the whole request and leaves no half-created user.
	badEmail := "e1-rollback-" + tid + "@example.test"
	if _, err := userSvc.Create(ctx, service.UserCreateInput{
		Email: badEmail, Password: "Passw0rd!e1", OrgIDs: []string{"missing-" + tid},
	}); err == nil {
		t.Fatal("create with missing org must fail")
	}
	var count int64
	if err := gdb.Model(&domain.User{}).Where("tenant_id = ? AND email = ?", tid, badEmail).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("rollback failed: %d half-created users remain", count)
	}

	// O14: the same operation ID with the same input replays the committed user.
	opCtx := domain.WithUser(domain.WithIdentityTenant(ctx, tid), "u-e1-actor")
	opCtx = uow.WithOperationID(opCtx, "e1-create-"+tid)
	created, err := userSvc.Create(opCtx, service.UserCreateInput{
		Email: "e1-replay-" + tid + "@example.test", Password: "Passw0rd!e1", DisplayName: "replay",
	})
	if err != nil {
		t.Fatalf("create with operation id: %v", err)
	}
	if created.Version < 1 || created.CredentialVersion < 1 {
		t.Fatalf("persisted version/revision must be returned to callers (SCIM ETag depends on it): %+v", created)
	}
	replayed, err := userSvc.Create(opCtx, service.UserCreateInput{
		Email: "e1-replay-" + tid + "@example.test", Password: "Passw0rd!e1", DisplayName: "replay",
	})
	if err != nil || replayed == nil || replayed.ID != created.ID {
		t.Fatalf("replay must return the same user: user=%v err=%v", replayed, err)
	}
	if _, err := userSvc.Create(opCtx, service.UserCreateInput{
		Email: "e1-different-" + tid + "@example.test", Password: "Passw0rd!e1",
	}); !errors.Is(err, uow.ErrOperationConflict) {
		t.Fatalf("same operation id with different input must conflict, got %v", err)
	}

	// P2-01: runtime registration is persisted, readable, updatable and removable.
	secret, app, err := appSvc.Create(ctx, service.AppCreateInput{
		Name: "E1 RP " + tid, ClientID: "e1-rp-" + tid, ClientType: "confidential",
		RedirectURIs: []string{"https://rp.example.test/callback"},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
	})
	if err != nil || secret == "" || app == nil {
		t.Fatalf("register runtime client: %v", err)
	}
	stored, err := appRepo.GetByClientID(ctx, "e1-rp-"+tid)
	if err != nil || stored.SecretHash == "" || stored.SecretHash == secret {
		t.Fatalf("client secret must be stored as a hash: err=%v", err)
	}
	if _, err := appSvc.Update(ctx, app.ID, service.AppUpdateInput{Status: "disabled"}); err != nil {
		t.Fatalf("disable runtime client: %v", err)
	}
	after, err := appRepo.GetByID(ctx, app.ID)
	if err != nil || after.Status != "disabled" {
		t.Fatalf("disabled status must persist: app=%v err=%v", after, err)
	}
	if err := appSvc.Delete(ctx, app.ID); err != nil {
		t.Fatalf("delete runtime client: %v", err)
	}
	if _, err := appRepo.GetByID(ctx, app.ID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("deleted client must be gone, got %v", err)
	}
}
