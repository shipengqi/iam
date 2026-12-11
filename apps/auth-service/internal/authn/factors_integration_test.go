package authn_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"gorm.io/gorm"
)

// 真实 PG 上验证 GormFactorReader 的跨租户隔离（AUTH-02）。
// B1_DB_DSN 未设置时跳过；与其他集成测试共用同一约定。

func randSuffix(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return hex.EncodeToString(b)
}

// seedForeignTenant 造一个「另一个租户」及其用户，返回 tenantID/userID。
// 清理注册在 dbtest 之后，因此先于关闭连接执行（t.Cleanup 后进先出）。
func seedForeignTenant(t *testing.T, gdb *gorm.DB) (string, string) {
	t.Helper()
	tenantID := "t_foreign_" + randSuffix(t)
	userID := "u_foreign_" + randSuffix(t)
	tenant := domain.Tenant{ID: tenantID, Code: tenantID, Name: "foreign", AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}"}
	if err := gdb.Create(&tenant).Error; err != nil {
		t.Fatalf("create foreign tenant: %v", err)
	}
	user := domain.User{ID: userID, TenantID: tenantID, Username: userID, PasswordHash: "hash", Status: domain.AccountActive}
	if err := gdb.Create(&user).Error; err != nil {
		t.Fatalf("create foreign user: %v", err)
	}
	t.Cleanup(func() {
		_ = gdb.Exec("DELETE FROM authenticators WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM users WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", tenantID).Error
	})
	return tenantID, userID
}

// TestFactorsAreTenantIsolated：以租户 A 的身份读租户 B 的用户必须查不到，
// 而不是读到对方的因子；同一 userID 在租户 B 下则能正常读到。
func TestFactorsAreTenantIsolated(t *testing.T) {
	gdb, _, tenantA, _ := dbtest.New(t)
	store := db.New(gdb)
	reader := authn.NewGormFactorReader(store)

	tenantB, userB := seedForeignTenant(t, gdb)
	confirmed := time.Now().UTC()
	auth := domain.Authenticator{
		ID: "a_" + userB, TenantID: tenantB, UserID: userB, Kind: "totp",
		Status: domain.AuthenticatorActive, ConfirmedAt: &confirmed,
	}
	if err := gdb.Create(&auth).Error; err != nil {
		t.Fatalf("create authenticator: %v", err)
	}

	// 正向对照：租户 B 自己能读到该用户的 TOTP（证明夹具有效）。
	own, err := reader.Factors(context.Background(), tenantB, userB)
	if err != nil || !own.TOTP {
		t.Fatalf("租户 B 应读到自己的 TOTP: %+v, err=%v", own, err)
	}

	// 反向：租户 A 读同一个 userID 必须查不到用户行。
	if _, err := reader.Factors(context.Background(), tenantA, userB); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("跨租户读取必须返回 NotFound, got %v", err)
	}
}
