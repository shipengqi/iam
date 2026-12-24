package mfa

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/pquerna/otp/totp"
)

type storeFixture struct {
	store             Store
	ctx               context.Context
	tenantID          string
	userID            string
	advance           func(time.Duration)
	now               func() time.Time
	credentialVersion func(t *testing.T) int64
	mfaRequired       func(t *testing.T) bool
}

// TestStoreContract 验证 GormSecretStore 与 MemoryStore 在同一黑盒契约下行为一致：
// pending/active 隔离、单步防重放、规范化恢复码、Status、ReplaceRecoveryCodes 与 Delete(clearRequirement)。
func TestStoreContract(t *testing.T) {
	factories := map[string]func(t *testing.T) storeFixture{
		"memory": func(t *testing.T) storeFixture {
			t.Helper()
			current := time.Unix(1800000000, 0).UTC()
			s := NewMemoryStore()
			s.now = func() time.Time { return current }
			return storeFixture{
				store:    s,
				ctx:      context.Background(),
				tenantID: "t1",
				userID:   "u1",
				advance:  func(d time.Duration) { current = current.Add(d) },
				now:      func() time.Time { return current },
				credentialVersion: func(*testing.T) int64 {
					return s.CredentialVersion("t1", "u1")
				},
				mfaRequired: func(*testing.T) bool {
					return s.MFARequired("t1", "u1")
				},
			}
		},
		"gorm": func(t *testing.T) storeFixture {
			t.Helper()
			gdb, ctx, tid, uid := dbtest.New(t)
			current := time.Unix(1800000000, 0).UTC()
			s, err := NewGormSecretStore(db.New(gdb), make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			s.now = func() time.Time { return current }
			return storeFixture{
				store:    s,
				ctx:      ctx,
				tenantID: tid,
				userID:   uid,
				advance:  func(d time.Duration) { current = current.Add(d) },
				now:      func() time.Time { return current },
				credentialVersion: func(t *testing.T) int64 {
					t.Helper()
					var u domain.User
					if err := gdb.First(&u, "id = ?", uid).Error; err != nil {
						t.Fatal(err)
					}
					return u.CredentialVersion
				},
				mfaRequired: func(t *testing.T) bool {
					t.Helper()
					var u domain.User
					if err := gdb.First(&u, "id = ?", uid).Error; err != nil {
						t.Fatal(err)
					}
					return u.MFARequired
				},
			}
		},
	}

	for name, newFixture := range factories {
		t.Run(name, func(t *testing.T) {
			runStoreContract(t, newFixture)
		})
	}
}

func runStoreContract(t *testing.T, newFixture func(t *testing.T) storeFixture) {
	t.Run("pending does not overwrite active and recovery codes normalize", func(t *testing.T) {
		f := newFixture(t)
		mgr := NewManager("IAM", f.store)

		// 未绑定状态
		st, err := mgr.Status(f.ctx, f.tenantID, f.userID)
		if err != nil || st.Enabled || st.Pending || st.RecoveryCodesRemaining != 0 {
			t.Fatalf("initial status = %+v, err=%v", st, err)
		}
		if ok, err := f.store.ConsumeRecoveryCode(f.ctx, f.tenantID, f.userID, "not-enrolled"); ok || err != nil {
			t.Fatalf("unbound consume = %v/%v, want false,nil", ok, err)
		}

		// 首次注册为 pending，恢复码与普通校验均不可用
		first, err := mgr.Enroll(f.ctx, f.tenantID, f.userID, "alice@example.com")
		if err != nil {
			t.Fatal(err)
		}
		st, err = mgr.Status(f.ctx, f.tenantID, f.userID)
		if err != nil || st.Enabled || !st.Pending || st.RecoveryCodesRemaining != 0 {
			t.Fatalf("pending status = %+v, err=%v", st, err)
		}
		if ok, err := f.store.ConsumeRecoveryCode(f.ctx, f.tenantID, f.userID, first.RecoveryCodes[0]); ok || err != nil {
			t.Fatalf("pending recovery code must not consume: %v/%v", ok, err)
		}

		// 确认激活：代际递增、mfa_required 置真、同时间步不可重放
		c1, _ := totp.GenerateCode(first.Secret, f.now())
		if err := mgr.Confirm(f.ctx, f.tenantID, f.userID, c1); err != nil {
			t.Fatalf("confirm first: %v", err)
		}
		if got := f.credentialVersion(t); got != 2 {
			t.Fatalf("credential_version after confirm = %d, want 2", got)
		}
		if !f.mfaRequired(t) {
			t.Fatal("mfa_required should be true after confirm")
		}
		if err := mgr.VerifyTOTPOnly(f.ctx, f.tenantID, f.userID, c1); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("same step replay = %v, want ErrInvalidCode", err)
		}

		// 再次 Enroll 只写入 pending，原 active 密钥与恢复码保持有效
		second, err := mgr.Enroll(f.ctx, f.tenantID, f.userID, "alice@example.com")
		if err != nil {
			t.Fatal(err)
		}
		st, err = mgr.Status(f.ctx, f.tenantID, f.userID)
		if err != nil || !st.Enabled || !st.Pending || st.RecoveryCodesRemaining != 10 {
			t.Fatalf("reenroll status = %+v, err=%v", st, err)
		}

		// 恢复码规范化：小写 + 去连字符 + 前后空白均可消费，且仅一次
		raw := "  " + strings.ToLower(strings.ReplaceAll(first.RecoveryCodes[0], "-", "")) + "  "
		if ok, err := f.store.ConsumeRecoveryCode(f.ctx, f.tenantID, f.userID, raw); !ok || err != nil {
			t.Fatalf("normalized recovery code consume = %v/%v, want true,nil", ok, err)
		}
		if ok, err := f.store.ConsumeRecoveryCode(f.ctx, f.tenantID, f.userID, first.RecoveryCodes[0]); ok || err != nil {
			t.Fatalf("recovery code replay = %v/%v, want false,nil", ok, err)
		}
		st, _ = mgr.Status(f.ctx, f.tenantID, f.userID)
		if st.RecoveryCodesRemaining != 9 {
			t.Fatalf("remaining codes = %d, want 9", st.RecoveryCodesRemaining)
		}

		// 确认 second 替换 active 并递增代际
		f.advance(30 * time.Second)
		c2, _ := totp.GenerateCode(second.Secret, f.now())
		if err := mgr.Confirm(f.ctx, f.tenantID, f.userID, c2); err != nil {
			t.Fatalf("confirm second: %v", err)
		}
		if got := f.credentialVersion(t); got != 3 {
			t.Fatalf("credential_version after reconfirm = %d, want 3", got)
		}

		// RegenerateRecoveryCodes 替换批次，旧批次作废、新批次满 10 个
		regen, err := mgr.RegenerateRecoveryCodes(f.ctx, f.tenantID, f.userID)
		if err != nil || len(regen) != 10 {
			t.Fatalf("regenerate = %d, err=%v", len(regen), err)
		}
		if ok, err := f.store.ConsumeRecoveryCode(f.ctx, f.tenantID, f.userID, second.RecoveryCodes[0]); ok || err != nil {
			t.Fatalf("old recovery batch must be revoked: %v/%v", ok, err)
		}
		if ok, err := f.store.ConsumeRecoveryCode(f.ctx, f.tenantID, f.userID, regen[0]); !ok || err != nil {
			t.Fatalf("new recovery code rejected: %v/%v", ok, err)
		}
	})

	t.Run("delete preserves or clears mfa_required explicitly", func(t *testing.T) {
		f := newFixture(t)
		mgr := NewManager("IAM", f.store)

		enroll, err := mgr.Enroll(f.ctx, f.tenantID, f.userID, "alice@example.com")
		if err != nil {
			t.Fatal(err)
		}
		code, _ := totp.GenerateCode(enroll.Secret, f.now())
		if err := mgr.Confirm(f.ctx, f.tenantID, f.userID, code); err != nil {
			t.Fatal(err)
		}

		// 普通 Disable 保留 mfa_required=true，代际递增
		if err := mgr.Disable(f.ctx, f.tenantID, f.userID); err != nil {
			t.Fatal(err)
		}
		if !f.mfaRequired(t) {
			t.Fatal("Disable must preserve mfa_required")
		}
		if got := f.credentialVersion(t); got != 3 {
			t.Fatalf("credential_version after Disable = %d, want 3", got)
		}

		// 重新绑定后使用 DisableSelfService(clearRequirement=true) 清除 mfa_required
		f.advance(30 * time.Second)
		enroll2, err := mgr.Enroll(f.ctx, f.tenantID, f.userID, "alice@example.com")
		if err != nil {
			t.Fatal(err)
		}
		code2, _ := totp.GenerateCode(enroll2.Secret, f.now())
		if err := mgr.Confirm(f.ctx, f.tenantID, f.userID, code2); err != nil {
			t.Fatal(err)
		}
		ver, err := mgr.DisableSelfService(f.ctx, f.tenantID, f.userID, true)
		if err != nil {
			t.Fatal(err)
		}
		if ver != 5 || f.credentialVersion(t) != 5 {
			t.Fatalf("version = %d / stored %d, want 5", ver, f.credentialVersion(t))
		}
		if f.mfaRequired(t) {
			t.Fatal("DisableSelfService(clearRequirement=true) must clear mfa_required")
		}
		st, err := mgr.Status(f.ctx, f.tenantID, f.userID)
		if err != nil || st.Enabled || st.Pending || st.RecoveryCodesRemaining != 0 {
			t.Fatalf("status after disable = %+v, err=%v", st, err)
		}
	})
}
