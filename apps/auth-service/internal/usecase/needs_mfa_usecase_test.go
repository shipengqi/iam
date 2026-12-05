package usecase_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// recordingChallengeStore 包装真实 store，记录 Issue 的参数与次数。
type recordingChallengeStore struct {
	inner  mfachallenge.Store
	issues int
	tenant string
	user   string
	last   mfachallenge.Challenge
}

func (s *recordingChallengeStore) Issue(ctx context.Context, tenantID, userID string) (string, error) {
	token, err := s.inner.Issue(ctx, tenantID, userID)
	if err == nil {
		s.issues++
		s.tenant = tenantID
		s.user = userID
	}
	return token, err
}

func (s *recordingChallengeStore) IssueTransaction(ctx context.Context, c mfachallenge.Challenge) (mfachallenge.Issued, error) {
	issued, err := s.inner.IssueTransaction(ctx, c)
	if err == nil {
		s.issues++
		s.tenant = c.TenantID
		s.user = c.UserID
		s.last = c
	}
	return issued, err
}

func (s *recordingChallengeStore) Reissue(ctx context.Context, c mfachallenge.Challenge) (mfachallenge.Issued, error) {
	return s.inner.Reissue(ctx, c)
}

func (s *recordingChallengeStore) MarkVerified(ctx context.Context, token string, c mfachallenge.Challenge) error {
	return s.inner.MarkVerified(ctx, token, c)
}

func (s *recordingChallengeStore) Clear(ctx context.Context, token string) error {
	return s.inner.Clear(ctx, token)
}

func (s *recordingChallengeStore) Inspect(ctx context.Context, token string) (mfachallenge.Challenge, error) {
	return s.inner.Inspect(ctx, token)
}

func (s *recordingChallengeStore) Consume(ctx context.Context, token string) (mfachallenge.Challenge, error) {
	return s.inner.Consume(ctx, token)
}

// failingChallengeStore 模拟存储不可用；错误原样上抛，绝不降级放行。
type failingChallengeStore struct{ err error }

func (s *failingChallengeStore) Issue(context.Context, string, string) (string, error) {
	return "", s.err
}

func (s *failingChallengeStore) IssueTransaction(context.Context, mfachallenge.Challenge) (mfachallenge.Issued, error) {
	return mfachallenge.Issued{}, s.err
}

func (s *failingChallengeStore) Reissue(context.Context, mfachallenge.Challenge) (mfachallenge.Issued, error) {
	return mfachallenge.Issued{}, s.err
}

func (s *failingChallengeStore) Consume(context.Context, string) (mfachallenge.Challenge, error) {
	return mfachallenge.Challenge{}, s.err
}

func (s *failingChallengeStore) MarkVerified(context.Context, string, mfachallenge.Challenge) error {
	return s.err
}

func (s *failingChallengeStore) Clear(context.Context, string) error { return s.err }

func (s *failingChallengeStore) Inspect(context.Context, string) (mfachallenge.Challenge, error) {
	return mfachallenge.Challenge{}, s.err
}

func needsMFAUsecase(user *domain.User, cfg domain.TenantConfig, store mfachallenge.Store) *usecase.AuthUsecase {
	users := newMemUserStore()
	users.add(user)
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	challenges := store
	if challenges == nil {
		challenges = mfachallenge.NewMemoryStore()
	}
	return usecase.New(usecase.Deps{
		Reader: users, Writer: users, Captchas: captcha.NewGate(captcha.NewMemoryStore()),
		Lockout:   lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
		Admission: adm, Challenges: challenges,
		Factors: testsupport.PasswordTOTPFactors{}, OrgPolicies: testsupport.BaselineOrgPolicy{},
	})
}

// assertNeedsMFA 断言「精确 NEEDS_MFA 错误 + mfa_token + expires_in=300 + 无 LoginResult」。
func assertNeedsMFA(t *testing.T, result *usecase.LoginResult, err error) string {
	t.Helper()
	if result != nil {
		t.Fatalf("needs MFA must not return LoginResult: %+v", result)
	}
	api, ok := err.(*response.APIError)
	if !ok {
		t.Fatalf("error type = %T, want *response.APIError", err)
	}
	if api.Code != response.CodeNeedsMFA || api.HTTPStatus != 401 {
		t.Fatalf("APIError = %+v, want NEEDS_MFA/401", api)
	}
	details, ok := api.Details.(map[string]any)
	if !ok {
		t.Fatalf("details type = %T", api.Details)
	}
	token, ok := details["mfa_token"].(string)
	if !ok || token == "" {
		t.Fatalf("mfa_token = %v", details["mfa_token"])
	}
	if details["expires_in"] != mfachallenge.ExpiresInSeconds {
		t.Fatalf("expires_in = %v, want %d", details["expires_in"], mfachallenge.ExpiresInSeconds)
	}
	return token
}

func TestLoginMFARequiredReturnsNeedsMFA(t *testing.T) {
	user := makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active")
	user.MFARequired = true
	recorder := &recordingChallengeStore{inner: mfachallenge.NewMemoryStore()}
	uc := needsMFAUsecase(user, domain.DefaultTenantConfig(), recorder)

	result, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	token := assertNeedsMFA(t, result, err)
	if recorder.issues != 1 || recorder.tenant != "t_1" || recorder.user != "u1" {
		t.Fatalf("Issue calls = %d tenant=%q user=%q", recorder.issues, recorder.tenant, recorder.user)
	}
	// 挑战可被消费一次，且绑定的是已准入租户与用户。
	challenge, err := recorder.Consume(context.Background(), token)
	if err != nil || challenge.TenantID != "t_1" || challenge.UserID != "u1" {
		t.Fatalf("challenge = %+v, err = %v", challenge, err)
	}
}

func TestLoginTenantRequireMFAReturnsNeedsMFA(t *testing.T) {
	user := makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active")
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.RequireMFA = true
	recorder := &recordingChallengeStore{inner: mfachallenge.NewMemoryStore()}
	uc := needsMFAUsecase(user, cfg, recorder)

	result, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	assertNeedsMFA(t, result, err)
	if recorder.issues != 1 {
		t.Fatalf("Issue calls = %d, want 1", recorder.issues)
	}
}

func TestLoginWithoutMFAKeepsOldBehavior(t *testing.T) {
	user := makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active")
	recorder := &recordingChallengeStore{inner: mfachallenge.NewMemoryStore()}
	uc := needsMFAUsecase(user, domain.DefaultTenantConfig(), recorder)

	result, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	if err != nil || result == nil || result.User.ID != "u1" {
		t.Fatalf("result = %+v, err = %v", result, err)
	}
	if recorder.issues != 0 {
		t.Fatalf("unexpected challenge issuance: %d", recorder.issues)
	}
}

func TestLoginChallengeIssueErrorPropagates(t *testing.T) {
	user := makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active")
	user.MFARequired = true
	boom := response.NewAPIError(response.CodeStateUnavailable, "challenge store down", nil)
	uc := needsMFAUsecase(user, domain.DefaultTenantConfig(), &failingChallengeStore{err: boom})

	result, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	if result != nil {
		t.Fatalf("must not return LoginResult: %+v", result)
	}
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeStateUnavailable || api.HTTPStatus != 503 {
		t.Fatalf("error = %v, want original 503", err)
	}
}

func TestLoginWrongPasswordDoesNotIssueChallenge(t *testing.T) {
	user := makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active")
	user.MFARequired = true
	recorder := &recordingChallengeStore{inner: mfachallenge.NewMemoryStore()}
	uc := needsMFAUsecase(user, domain.DefaultTenantConfig(), recorder)

	_, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "wrong"})
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeValidation || api.Message != "invalid identifier or password" {
		t.Fatalf("wrong password error = %v", err)
	}
	if recorder.issues != 0 {
		t.Fatal("wrong password must not issue MFA challenge")
	}
}

func TestLoginRequiresChallengeStoreAtConstruction(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("missing challenge store must be a composition error")
		}
	}()
	users := newMemUserStore()
	users.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(domain.DefaultTenantConfig(), "", 1))
	_ = usecase.New(usecase.Deps{
		Reader: users, Writer: users, Captchas: captcha.NewGate(captcha.NewMemoryStore()),
		Lockout:   lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
		Admission: adm, Challenges: nil, Factors: testsupport.PasswordTOTPFactors{},
		OrgPolicies: testsupport.BaselineOrgPolicy{},
	})
}
