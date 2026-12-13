package repository_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// ADMIN-09：SCIM 的租户上下文只来自 Token，认证查询必须同时完成准入判定。
// 停用/软删除的租户、被停用/软删除的绑定用户都必须让 Token 立刻失效，
// 否则这些主体在 SCIM 上保留完整的读写删除权限。
func TestSCIMTokenRepositoryIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_PG_DSN")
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
	repo := repository.NewGormSCIMTokenRepository(db.New(gdb))

	const (
		tenantID = "t_scim_token_int"
		userID   = "u_scim_token_int"
		code     = "scim_token_int"
	)
	cleanup := func() {
		_ = gdb.Exec(`DELETE FROM scim_tokens WHERE tenant_id = ?`, tenantID).Error
		_ = gdb.Exec(`DELETE FROM users WHERE tenant_id = ?`, tenantID).Error
		_ = gdb.Exec(`DELETE FROM tenants WHERE id = ?`, tenantID).Error
	}
	cleanup()
	defer cleanup()

	now := time.Now().UTC()
	if err := gdb.Create(&domain.Tenant{
		ID: tenantID, Code: code, Name: "SCIM Token Integration", Status: domain.AccountActive,
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", PolicyVersion: 1,
		CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	if err := gdb.Create(&domain.User{
		ID: userID, TenantID: tenantID, Username: "scim_token_int",
		PasswordHash: "test-password-hash", Status: domain.AccountActive,
	}).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	hash := func() string {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(buf)
	}
	ctx := domain.WithTenant(context.Background(), tenantID)
	boundHash, unboundHash := hash(), hash()
	boundUser := userID
	for _, token := range []*domain.SCIMToken{
		{ID: "scimt_int_bound", TenantID: tenantID, Name: "bound", UserID: &boundUser, Prefix: "int", TokenHash: boundHash, CreatedAt: now},
		{ID: "scimt_int_unbound", TenantID: tenantID, Name: "unbound", Prefix: "int", TokenHash: unboundHash, CreatedAt: now},
	} {
		if err := repo.Create(ctx, token); err != nil {
			t.Fatalf("create token %s: %v", token.ID, err)
		}
	}

	// lookup 断言「这个 Token 现在是否还能认证」，并把可见租户/主体带出来。
	lookup := func(t *testing.T, hash string) (*domain.SCIMToken, error) {
		t.Helper()
		return repo.GetByHash(context.Background(), hash)
	}
	assertAdmitted := func(t *testing.T, hash, wantTenant string, wantUser *string) {
		t.Helper()
		got, err := lookup(t, hash)
		if err != nil {
			t.Fatalf("token must be admitted: %v", err)
		}
		if got.ID == "" || got.TenantID != wantTenant {
			t.Fatalf("token = %+v, want tenant %q", got, wantTenant)
		}
		// 投影必须是 scim_tokens.*：tenants/users 的同名列不得覆盖 Token 字段。
		if wantUser == nil && got.UserID != nil {
			t.Fatalf("unbound token gained a user subject: %v", *got.UserID)
		}
		if wantUser != nil && (got.UserID == nil || *got.UserID != *wantUser) {
			t.Fatalf("token subject = %v, want %q", got.UserID, *wantUser)
		}
	}
	assertRejected := func(t *testing.T, hash, reason string) {
		t.Helper()
		if _, err := lookup(t, hash); err != repository.ErrNotFound {
			t.Fatalf("%s: token must be rejected with ErrNotFound, got %v", reason, err)
		}
	}

	setUserStatus := func(t *testing.T, status string) {
		t.Helper()
		if err := gdb.Model(&domain.User{}).Where("id = ?", userID).Update("status", status).Error; err != nil {
			t.Fatalf("set user status %s: %v", status, err)
		}
	}
	setUserDeleted := func(t *testing.T, deleted bool) {
		t.Helper()
		// 恢复必须 Unscoped：GORM 会给软删除模型自动追加 deleted_at IS NULL，
		// 已删除的行否则永远不会被更新。
		q := gdb
		if !deleted {
			q = gdb.Unscoped()
		}
		var at any
		if deleted {
			at = time.Now().UTC()
		}
		if err := q.Model(&domain.User{}).Where("id = ?", userID).Update("deleted_at", at).Error; err != nil {
			t.Fatalf("set user deleted=%v: %v", deleted, err)
		}
	}
	setTenantStatus := func(t *testing.T, status string) {
		t.Helper()
		if err := gdb.Model(&domain.Tenant{}).Where("id = ?", tenantID).Update("status", status).Error; err != nil {
			t.Fatalf("set tenant status %s: %v", status, err)
		}
	}
	setTenantDeleted := func(t *testing.T, deleted bool) {
		t.Helper()
		q := gdb
		if !deleted {
			q = gdb.Unscoped()
		}
		var at any
		if deleted {
			at = time.Now().UTC()
		}
		if err := q.Model(&domain.Tenant{}).Where("id = ?", tenantID).Update("deleted_at", at).Error; err != nil {
			t.Fatalf("set tenant deleted=%v: %v", deleted, err)
		}
	}

	assertAdmitted(t, boundHash, tenantID, &boundUser)
	assertAdmitted(t, unboundHash, tenantID, nil)

	// 绑定用户被停用：该 Token 立即失效，未绑定 Token 不受影响。
	setUserStatus(t, domain.AccountSuspended)
	assertRejected(t, boundHash, "suspended bound user")
	assertAdmitted(t, unboundHash, tenantID, nil)

	// 用户恢复：Token 重新可用（状态是唯一真相，不缓存准入结论）。
	setUserStatus(t, domain.AccountActive)
	assertAdmitted(t, boundHash, tenantID, &boundUser)

	// 绑定用户被软删除：同样必须失效。
	setUserDeleted(t, true)
	assertRejected(t, boundHash, "soft-deleted bound user")
	setUserDeleted(t, false)
	assertAdmitted(t, boundHash, tenantID, &boundUser)

	// 租户被停用：所有 Token（含未绑定主体的）都必须失效。
	setTenantStatus(t, domain.AccountSuspended)
	assertRejected(t, boundHash, "suspended tenant")
	assertRejected(t, unboundHash, "suspended tenant")
	setTenantStatus(t, domain.AccountActive)
	assertAdmitted(t, unboundHash, tenantID, nil)

	// 租户被软删除：同样失效。
	setTenantDeleted(t, true)
	assertRejected(t, boundHash, "soft-deleted tenant")
	setTenantDeleted(t, false)

	// 未撤销、活跃租户下的 Token 仍然可用；撤销后立即失效。
	assertAdmitted(t, unboundHash, tenantID, nil)
	if err := repo.Touch(ctx, "scimt_int_unbound"); err != nil {
		t.Fatalf("touch: %v", err)
	}
	if err := repo.Revoke(ctx, "scimt_int_unbound"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	assertRejected(t, unboundHash, "revoked token")
}
