package repository_test

import (
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
)

// TestE2BackchannelRegistrationRealDependencies covers the E2 registration
// surface through the same AppService used by POST /api/v1/apps. It runs in
// both PostgreSQL and MySQL verification databases with B1_DB_DSN set.
func TestE2BackchannelRegistrationRealDependencies(t *testing.T) {
	gdb, ctx, tid, _ := dbtest.New(t)
	appRepo := repository.NewGormAppRepository(db.New(gdb))
	svc := service.NewAppService(appRepo)
	t.Cleanup(func() { _ = gdb.Exec("DELETE FROM apps WHERE tenant_id = ?", tid).Error })

	uri := "https://rp.example.test/backchannel"
	_, app, err := svc.Create(ctx, service.AppCreateInput{
		Name: "E2 RP", ClientID: "e2-rp-" + tid, ClientType: "public",
		RedirectURIs:                     []string{"https://rp.example.test/cb"},
		PostLogoutRedirectURIs:           []string{"https://rp.example.test/bye"},
		BackChannelLogoutURI:             uri,
		BackChannelLogoutSessionRequired: true,
	})
	if err != nil || app == nil {
		t.Fatalf("register client with back-channel endpoint: %v", err)
	}
	stored, err := appRepo.GetByID(ctx, app.ID)
	if err != nil || stored.BackChannelLogoutURI != uri || !stored.BackChannelLogoutSessionRequired {
		t.Fatalf("back-channel registration did not persist: app=%+v err=%v", stored, err)
	}

	if _, _, err := svc.Create(ctx, service.AppCreateInput{
		Name: "E2 bad RP", ClientID: "e2-bad-" + tid,
		RedirectURIs:         []string{"https://rp.example.test/cb"},
		BackChannelLogoutURI: "https://rp.example.test/backchannel#fragment",
	}); err == nil {
		t.Fatal("fragment in back-channel URI must be rejected")
	}

	empty, disabled := "", false
	if _, err := svc.Update(ctx, app.ID, service.AppUpdateInput{
		BackChannelLogoutURI: &empty, BackChannelLogoutSessionRequired: &disabled,
	}); err != nil {
		t.Fatalf("clear back-channel registration: %v", err)
	}
	cleared, err := appRepo.GetByID(ctx, app.ID)
	if err != nil || cleared.BackChannelLogoutURI != "" || cleared.BackChannelLogoutSessionRequired {
		t.Fatalf("cleared registration did not persist: app=%+v err=%v", cleared, err)
	}
}
