package usecase_test

import (
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func noCaptchaUsecase(store *memUserStore, locks *lockout.Service) *usecase.AuthUsecase {
	adm := tenantadmission.NewStubAdmission()
	cfg := domain.DefaultTenantConfig()
	cfg.Login.BehaviorCaptchaAfter = 0
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	return testsupport.AuthUsecase(store, store, captcha.NewMemoryStore(), locks, adm)
}

// TestLoginFailuresMergeAcrossIdentifiers 守护归并：手机号失败累计到阈值后，
// 换邮箱或用户名（即使密码正确）也必须被同一把 userID 锁拒绝。
func TestLoginFailuresMergeAcrossIdentifiers(t *testing.T) {
	store := newMemUserStore()
	u := makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active")
	u.Username = "alice"
	store.add(u)
	locks := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	uc := noCaptchaUsecase(store, locks)

	for i := 0; i < lockout.DefaultPolicy().MaxFailures; i++ {
		if _, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "wrong"}); err == nil {
			t.Fatalf("bad password attempt %d succeeded", i)
		}
	}
	for _, identifier := range []string{"a@x.com", "alice", "13800000001"} {
		_, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: identifier, Password: "Str0ng!Pass"})
		var apiErr *response.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != response.CodeAccountLocked {
			t.Fatalf("login by %s must be locked by merged counter: %v", identifier, err)
		}
	}
}

// TestUnknownIdentifierStillCounted 守护防洪水：解析不到用户时仍按 identifier 计数。
func TestUnknownIdentifierStillCounted(t *testing.T) {
	store := newMemUserStore()
	locks := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	uc := noCaptchaUsecase(store, locks)

	for i := 0; i < lockout.DefaultPolicy().MaxFailures; i++ {
		_, _ = uc.Login(authCtx(), usecase.LoginInput{Identifier: "nobody@example.com", Password: "wrong"})
	}
	st, err := locks.Check(authCtx(), lockout.IdentifierKey("t_1", "nobody@example.com"))
	if err != nil || !st.Locked {
		t.Fatalf("unknown identifier must be locked: status=%+v err=%v", st, err)
	}
}
