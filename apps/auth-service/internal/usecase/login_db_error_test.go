package usecase_test

import (
	"context"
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

type failingUserStore struct {
	*memUserStore
	err error
}

func (s *failingUserStore) GetByPhone(context.Context, string) (*domain.User, error) {
	return nil, s.err
}

// 权威账号状态读不到时必须返回 503，不能伪装成密码错误，更不能累加失败计数
// 把合法用户锁死。
func TestLoginUserLookupFailureFailsClosedWithoutLockout(t *testing.T) {
	store := &failingUserStore{memUserStore: newMemUserStore(), err: errors.New("database unavailable")}
	locks := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	admission := tenantadmission.NewStubAdmission()
	cfg := domain.DefaultTenantConfig()
	cfg.Login.BehaviorCaptchaAfter = 0
	admission.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	uc := testsupport.AuthUsecase(store, store, captcha.NewMemoryStore(), locks, admission)

	_, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	apiErr, ok := err.(*response.APIError)
	if !ok || apiErr.Code != response.CodeStateUnavailable {
		t.Fatalf("login with unreadable account state: got %T %v, want 503", err, err)
	}
	status, err := locks.Check(authCtx(), lockout.IdentifierKey("t_1", "13800000001"))
	if err != nil || status.Failures != 0 {
		t.Fatalf("DB failure must not poison lockout: status=%+v err=%v", status, err)
	}
}
