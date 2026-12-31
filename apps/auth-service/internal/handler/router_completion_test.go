package handler

import (
	"context"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/accountrecovery"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/orgmfapolicy"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/selfservice"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/passwordhistory"
)

// 登录模块装配测试只关心「构造期把什么装进去了」，因此用户读写与策略读取
// 用空实现：任何被调用即返回「不存在」，不会伪装成可用账号。

type routerTestUsers struct{}

func (routerTestUsers) GetByPhone(context.Context, string) (*domain.User, error) {
	return nil, usecase.ErrUserNotFound
}

func (routerTestUsers) GetByEmail(context.Context, string) (*domain.User, error) {
	return nil, usecase.ErrUserNotFound
}

func (routerTestUsers) GetByUsername(context.Context, string) (*domain.User, error) {
	return nil, usecase.ErrUserNotFound
}

func (routerTestUsers) GetByID(context.Context, string) (*domain.User, error) {
	return nil, usecase.ErrUserNotFound
}

func (routerTestUsers) ExistsByPhone(context.Context, string) (bool, error) { return false, nil }
func (routerTestUsers) ExistsByEmail(context.Context, string) (bool, error) { return false, nil }

func (routerTestUsers) Create(context.Context, *domain.User) error { return nil }

func (routerTestUsers) RecordLogin(context.Context, string, string, time.Time) error { return nil }

func (routerTestUsers) UpdatePasswordWithHistory(context.Context, string, string, string, string, int) error {
	return nil
}

type routerTestFactors struct{}

func (routerTestFactors) Factors(context.Context, string, string) (authn.Factors, error) {
	return authn.Factors{}, nil
}

type routerTestOrgPolicies struct{}

func (routerTestOrgPolicies) ForUser(context.Context, string, string) (orgmfapolicy.Policy, error) {
	return orgmfapolicy.Policy{}, nil
}

type routerTestRecovery struct{}

func (routerTestRecovery) RequestReset(context.Context, accountrecovery.ResetRequest) error {
	return nil
}

func (routerTestRecovery) RequestVerification(context.Context, string, string, string) error {
	return nil
}

func (routerTestRecovery) ResendVerification(context.Context, accountrecovery.ResendRequest) error {
	return nil
}

func (routerTestRecovery) VerifyEmail(context.Context, string) error   { return nil }
func (routerTestRecovery) Reset(context.Context, string, string) error { return nil }

func routerTestDeps(surface *httpsurface.Surface) RouterDeps {
	users := routerTestUsers{}
	auth := usecase.New(usecase.Deps{
		Reader: users, Writer: users,
		Captchas:   captcha.NewGate(captcha.NewMemoryStore()),
		Lockout:    lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
		Admission:  tenantadmission.NewStubAdmission(),
		Challenges: mfachallenge.NewMemoryStore(),
		Factors:    routerTestFactors{}, OrgPolicies: routerTestOrgPolicies{},
	})
	sessions := sso.NewMemoryStore()
	mfaMgr := mfa.NewManager("IAM", mfa.NewMemoryStore())
	sessionIss := sessionissue.NewStub(sessions)
	auditor := notify.NewAuditor(&notify.NoopQueue{})
	return RouterDeps{
		Surface:  surface,
		Auth:     auth,
		Limiter:  ratelimit.NewNoop(),
		Auditor:  auditor,
		Recovery: routerTestRecovery{},
		MFA:      mfaMgr,
		Subject:  NewSubjectResolver(sessions, nil),
		SelfService: selfservice.New(selfservice.Deps{
			Admission:       tenantadmission.NewStubAdmission(),
			Policy:          auth,
			Completion:      auth.Completion(),
			Users:           routerTestUsers{},
			PasswordHistory: passwordhistory.New(passwordhistory.NewMemoryStore()),
			MFA:             mfaMgr,
			Transactions:    selfservice.NewMemoryTransactions(auditor, nil),
			Sessions:        sessions,
			SessionIss:      sessionIss,
			Limiter:         ratelimit.NewNoop(),
		}),
		Challenges: mfachallenge.NewMemoryStore(),
		SessionIss: sessionIss,
		Issuer:     "https://auth.example.com",
	}
}

// TestNewRouterInitializesCompletionAtConstruction 固化 AUTH-17 的修复：
// MFA 完成状态机在构造期装配，首个 MFA 请求不再写 Router 字段。
// 若退回惰性初始化，NewRouter 返回后该字段为空，本用例立即失败。
func TestNewRouterInitializesCompletionAtConstruction(t *testing.T) {
	surface := httpsurface.New(httpsurface.Deps{})
	router := NewRouter(routerTestDeps(surface))

	if router.completionModule == nil {
		t.Fatal("completionModule must be built by NewRouter, not on first MFA request")
	}
	if router.completionModule.completion != router.auth.Completion() {
		t.Fatal("completion module must share AuthUsecase's single authcompletion.Module")
	}
	if router.completionModule.factors == nil || router.completionModule.issuer == nil ||
		router.completionModule.challenges == nil || router.completionModule.completion == nil {
		t.Fatal("completion module must own every seam it was constructed with")
	}
}

// TestRouterCompletionIsReadOnlyAfterConstruction 断言重复取用不产生新实例：
// 独占实例意味着请求期没有共享写，并发首访之间不存在数据竞争。
func TestRouterCompletionIsReadOnlyAfterConstruction(t *testing.T) {
	router := NewRouter(routerTestDeps(httpsurface.New(httpsurface.Deps{})))
	first := router.completionModule

	done := make(chan *mfaComplete, 8)
	for i := 0; i < cap(done); i++ {
		go func() { done <- router.completionModule }()
	}
	for i := 0; i < cap(done); i++ {
		if got := <-done; got != first {
			t.Fatal("concurrent readers must observe the construction-time instance")
		}
	}
	if router.completionModule != first {
		t.Fatal("completion module must not be replaced after construction")
	}
}

// TestMountKeepsHTTPDecoupledCompletionModule 断言 mfaComplete 与 surface 解耦后，
// 换 surface 挂载只需更新 router.surface，不再重建完成状态机。
func TestMountKeepsHTTPDecoupledCompletionModule(t *testing.T) {
	first := httpsurface.New(httpsurface.Deps{})
	second := httpsurface.New(httpsurface.Deps{})
	router := NewRouter(routerTestDeps(first))
	before := router.completionModule

	router.Mount(second)
	if router.surface != second {
		t.Fatal("router must bind the mounted surface")
	}
	if router.completionModule != before {
		t.Fatal("HTTP-decoupled completion module should not be rebuilt on Mount")
	}

	// 同实例重复挂载是空操作（否则 gin 会因重复注册 panic）。
	router.Mount(second)
	if router.surface != second {
		t.Fatal("repeated mount of the same surface must stay idempotent")
	}
}
