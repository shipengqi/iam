package repository

import (
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"gorm.io/gorm/clause"
)

// 验证时间是账号资料的一部分：MarkEmailVerified 写入后必须落库，
// 否则接口返回成功、回读仍是 null（ADMIN-02）。
func TestUserUpdateColumnsIncludeVerificationTimestamps(t *testing.T) {
	now := time.Now().UTC()
	u := &domain.User{ID: "u1", TenantID: "t1", EmailVerifiedAt: &now, PhoneVerifiedAt: &now}

	columns := userUpdateColumns(u, 7)

	email, ok := columns["email_verified_at"]
	if !ok {
		t.Fatal("email_verified_at missing: confirmed email would never persist")
	}
	if email != u.EmailVerifiedAt {
		t.Fatalf("email_verified_at = %v, want %v", email, u.EmailVerifiedAt)
	}
	phone, ok := columns["phone_verified_at"]
	if !ok {
		t.Fatal("phone_verified_at missing: confirmed phone would never persist")
	}
	if phone != u.PhoneVerifiedAt {
		t.Fatalf("phone_verified_at = %v, want %v", phone, u.PhoneVerifiedAt)
	}
}

// nil 必须作为可写入的零值出现：改绑邮箱/手机号要靠它清除旧的验证状态。
// 若列被省略，Updates(map) 不会清空数据库里的非空时间。
func TestUserUpdateColumnsWriteNilVerification(t *testing.T) {
	u := &domain.User{ID: "u1", TenantID: "t1"}

	columns := userUpdateColumns(u, 1)

	if got, ok := columns["email_verified_at"]; !ok || got != (*time.Time)(nil) {
		t.Fatalf("email_verified_at = %v (present=%v), want explicit nil", got, ok)
	}
	if got, ok := columns["phone_verified_at"]; !ok || got != (*time.Time)(nil) {
		t.Fatalf("phone_verified_at = %v (present=%v), want explicit nil", got, ok)
	}
}

// 版本递增仍必须是 SQL 表达式，不能退回调用方计算出的绝对值。
func TestUserUpdateColumnsKeepAtomicVersion(t *testing.T) {
	columns := userUpdateColumns(&domain.User{ID: "u1", TenantID: "t1"}, 1)
	expr, ok := columns["version"].(clause.Expr)
	if !ok || expr.SQL != "version + 1" {
		t.Fatalf("version = %#v, want clause.Expr(version + 1)", columns["version"])
	}
}
