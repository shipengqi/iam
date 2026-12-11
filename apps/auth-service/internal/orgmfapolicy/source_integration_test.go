package orgmfapolicy_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/orgmfapolicy"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"gorm.io/gorm"
)

// 真实 PG 上验证 GormReader 的跨租户隔离（AUTH-02）。
// B1_DB_DSN 未设置时跳过；与其他集成测试共用同一约定。

func randSuffix(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return hex.EncodeToString(b)
}

// seedForeignOrg 造另一个租户：用户 + 要求 TOTP 的组织 + 生效成员关系。
// 清理注册在 dbtest 之后，因此先于关闭连接执行（t.Cleanup 后进先出）。
func seedForeignOrg(t *testing.T, gdb *gorm.DB) (tenantID, userID string) {
	t.Helper()
	tenantID = "t_foreign_" + randSuffix(t)
	userID = "u_foreign_" + randSuffix(t)
	orgID := "o_foreign_" + randSuffix(t)

	tenant := domain.Tenant{ID: tenantID, Code: tenantID, Name: "foreign", AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}"}
	if err := gdb.Create(&tenant).Error; err != nil {
		t.Fatalf("create foreign tenant: %v", err)
	}
	user := domain.User{ID: userID, TenantID: tenantID, Username: userID, PasswordHash: "hash", Status: domain.AccountActive}
	if err := gdb.Create(&user).Error; err != nil {
		t.Fatalf("create foreign user: %v", err)
	}
	org := domain.Org{ID: orgID, TenantID: tenantID, Code: orgID, Name: orgID, Path: "/" + orgID,
		MFAPolicy: `{"require_mfa":true,"allowed_factors":["totp"]}`}
	if err := gdb.Create(&org).Error; err != nil {
		t.Fatalf("create foreign org: %v", err)
	}
	m := domain.UserOrg{ID: "m_foreign_" + randSuffix(t), TenantID: tenantID, UserID: userID, OrgID: orgID, Status: domain.MembershipActive}
	if err := gdb.Create(&m).Error; err != nil {
		t.Fatalf("create foreign membership: %v", err)
	}
	t.Cleanup(func() {
		_ = gdb.Exec("DELETE FROM user_orgs WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM orgs WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM users WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", tenantID).Error
	})
	return tenantID, userID
}

// TestOrgMFAPolicyIsTenantIsolated：JOIN 查询必须按调用方租户过滤。
// 以租户 A 的身份查租户 B 的用户，必须得到「无组织加强」的默认基线，
// 而不是对方的 RequireMFA。
func TestOrgMFAPolicyIsTenantIsolated(t *testing.T) {
	gdb, _, tenantA, userA := dbtest.New(t)
	store := db.New(gdb)
	reader := orgmfapolicy.NewGormReader(store)

	tenantB, userB := seedForeignOrg(t, gdb)

	// 正向对照：租户 B 自己读到自己组织的加强要求。
	own, err := reader.ForUser(context.Background(), tenantB, userB)
	if err != nil {
		t.Fatalf("tenant B: %v", err)
	}
	if !own.RequireMFA || len(own.AllowedFactors) != 1 || own.AllowedFactors[0] != domain.OrgMFAFactorTOTP {
		t.Fatalf("租户 B 应读到自己的组织策略: %+v", own)
	}

	// 反向：租户 A 读租户 B 的用户必须回到默认基线。
	cross, err := reader.ForUser(context.Background(), tenantA, userB)
	if err != nil {
		t.Fatalf("tenant A: %v", err)
	}
	if cross.RequireMFA {
		t.Fatalf("跨租户读取泄漏了对方的组织策略: %+v", cross)
	}
	if len(cross.AllowedFactors) != 2 {
		t.Fatalf("跨租户读取必须回到默认基线: %+v", cross)
	}

	// 本租户无组织成员关系时同样是默认基线。
	plain, err := reader.ForUser(context.Background(), tenantA, userA)
	if err != nil || plain.RequireMFA {
		t.Fatalf("无成员关系应返回默认基线: %+v, err=%v", plain, err)
	}
}
