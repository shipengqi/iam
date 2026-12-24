package usecase_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/terms"
	"gorm.io/gorm"
)

// --- 内存 UserReader/Writer 桩 ---

type memUserStore struct {
	byPhone    map[string]*domain.User
	byEmail    map[string]*domain.User
	byName     map[string]*domain.User
	byID       map[string]*domain.User
	loginCalls int
	loginAt    time.Time
}

func newMemUserStore() *memUserStore {
	return &memUserStore{
		byPhone: map[string]*domain.User{}, byEmail: map[string]*domain.User{},
		byName: map[string]*domain.User{}, byID: map[string]*domain.User{},
	}
}

func (s *memUserStore) add(u *domain.User) {
	s.byID[u.ID] = u
	if u.Phone != "" {
		s.byPhone[u.Phone] = u
	}
	if u.Email != "" {
		s.byEmail[u.Email] = u
	}
	if u.Username != "" {
		s.byName[u.Username] = u
	}
}

func (s *memUserStore) GetByPhone(ctx context.Context, v string) (*domain.User, error) {
	if u, ok := s.byPhone[v]; ok {
		return u, nil
	}
	return nil, usecase.ErrUserNotFound
}
func (s *memUserStore) GetByEmail(ctx context.Context, v string) (*domain.User, error) {
	if u, ok := s.byEmail[v]; ok {
		return u, nil
	}
	return nil, usecase.ErrUserNotFound
}
func (s *memUserStore) GetByUsername(ctx context.Context, v string) (*domain.User, error) {
	if u, ok := s.byName[v]; ok {
		return u, nil
	}
	return nil, usecase.ErrUserNotFound
}
func (s *memUserStore) GetByID(ctx context.Context, v string) (*domain.User, error) {
	if u, ok := s.byID[v]; ok {
		return u, nil
	}
	return nil, usecase.ErrUserNotFound
}
func (s *memUserStore) ExistsByPhone(ctx context.Context, v string) (bool, error) {
	_, ok := s.byPhone[v]
	return ok, nil
}
func (s *memUserStore) ExistsByEmail(ctx context.Context, v string) (bool, error) {
	_, ok := s.byEmail[v]
	return ok, nil
}
func (s *memUserStore) Create(ctx context.Context, u *domain.User) error {
	s.add(u)
	return nil
}
func (s *memUserStore) RecordLogin(ctx context.Context, tenantID, userID string, at time.Time) error {
	s.loginCalls++
	s.loginAt = at
	if u, ok := s.byID[userID]; ok {
		copy := *u
		copy.LastLoginAt = &at
		s.byID[userID] = &copy
	}
	return nil
}

func makeUser(phone, email, password, status string) *domain.User {
	hash, _ := passwordhash.Default().Hash(password)
	var verifiedAt *time.Time
	if email != "" {
		now := time.Now().UTC()
		verifiedAt = &now
	}
	return &domain.User{
		ID: "u1", TenantID: "t_1", Phone: phone, Email: email, EmailVerifiedAt: verifiedAt,
		Username: phone, PasswordHash: hash, Status: status, CredentialVersion: 1,
	}
}

func newUsecase(store *memUserStore) (*usecase.AuthUsecase, captcha.Store) {
	caps := captcha.NewMemoryStore()
	return testsupport.AuthUsecase(store, store, caps,
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
		tenantadmission.NewStubAdmission()), caps
}

func authCtx() context.Context { return domain.WithTenant(context.Background(), "t_1") }

func TestLoginSuccessByPhone(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	uc, _ := newUsecase(store)

	result, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	if err != nil {
		t.Fatal(err)
	}
	if result.User.Phone != "13800000001" || result.NeedsRehash {
		t.Fatalf("result = %+v", result)
	}
}

func TestLoginSuccessByEmail(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	uc, _ := newUsecase(store)
	result, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "A@X.COM", Password: "Str0ng!Pass"})
	if err != nil || result.User.Email != "a@x.com" {
		t.Fatalf("login by email: %+v %v", result, err)
	}
}

func TestLoginWrongPasswordSameError(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	uc, _ := newUsecase(store)

	_, errExisting := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "wrong"})
	_, errMissing := uc.Login(authCtx(), usecase.LoginInput{Identifier: "99999999999", Password: "wrong"})

	api1 := errExisting.(*response.APIError)
	api2 := errMissing.(*response.APIError)
	if api1.Code != api2.Code || api1.Message != api2.Message {
		t.Fatalf("account enumeration leak: %+v vs %+v", api1, api2)
	}
}

func TestLoginSuspendedUserSameError(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "suspended"))
	uc, _ := newUsecase(store)
	_, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	api := err.(*response.APIError)
	if api.Message != "invalid identifier or password" {
		t.Fatalf("suspended user error leaked: %s", api.Message)
	}
}

// TestLoginDisabledAccountRunsPasswordHash 守护 AUTH-22：停用/挂起/已删除账号
// 必须与「账号不存在」走同成本密码校验，不能因提前短路形成耗时 oracle。
func TestLoginDisabledAccountRunsPasswordHash(t *testing.T) {
	probeHash, err := passwordhash.Default().Hash("iam-timing-probe")
	if err != nil {
		t.Fatal(err)
	}
	var baseline time.Duration
	for i := 0; i < 2; i++ {
		start := time.Now()
		_ = passwordhash.Default().Verify(probeHash, "wrong")
		if d := time.Since(start); baseline == 0 || d < baseline {
			baseline = d
		}
	}
	if baseline <= 0 {
		t.Fatal("password hash probe produced no measurable work")
	}

	deletedAt := gorm.DeletedAt{Time: time.Now(), Valid: true}
	cases := []struct {
		name  string
		build func() *domain.User
	}{
		{"suspended", func() *domain.User {
			return makeUser("13800000001", "a@x.com", "Str0ng!Pass", domain.AccountSuspended)
		}},
		{"deleted", func() *domain.User {
			u := makeUser("13800000001", "a@x.com", "Str0ng!Pass", domain.AccountActive)
			u.DeletedAt = deletedAt
			return u
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemUserStore()
			store.add(tc.build())
			uc, _ := newUsecase(store)
			start := time.Now()
			_, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
			elapsed := time.Since(start)
			api, ok := err.(*response.APIError)
			if !ok || api.Code != response.CodeValidation || api.Message != "invalid identifier or password" {
				t.Fatalf("disabled account login = %v, want invalid credentials", err)
			}
			// 允许调度抖动，但耗时必须达到同成本哈希校验的显著比例。
			if elapsed < baseline/2 {
				t.Fatalf("login took %v; expected at least half of a password hash verify (%v)", elapsed, baseline)
			}
		})
	}
}

func TestLoginLocksAfterFailures(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	// 关闭验证码要求，专注测锁定逻辑：阈值唯一来源是已准入配置的 Login.BehaviorCaptchaAfter。
	cfg := domain.DefaultTenantConfig()
	cfg.Login.BehaviorCaptchaAfter = 0
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	uc := testsupport.AuthUsecase(store, store, captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), adm)
	ctx := authCtx()

	for i := 0; i < 5; i++ {
		_, err := uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "wrong"})
		if err == nil {
			t.Fatalf("failure %d should fail", i)
		}
	}
	// 第 6 次即使密码正确也应被锁定
	_, err := uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	api := err.(*response.APIError)
	if api.Code != response.CodeAccountLocked {
		t.Fatalf("expected ACCOUNT_LOCKED, got %+v", api)
	}
	if api.HTTPStatus != http.StatusLocked {
		t.Fatalf("locked login must be 423, got %d", api.HTTPStatus)
	}
	if api.Details != nil || strings.Contains(api.Message, "locked") {
		t.Fatalf("locked login leaked account state: %+v", api)
	}
}

func TestLoginCaptchasAfterFailures(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaBehaviorEnabled = true
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	uc := testsupport.AuthUsecase(store, store, captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), adm)
	ctx := authCtx()

	// 前 3 次失败
	for i := 0; i < 3; i++ {
		uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "wrong"})
	}
	// 第 4 次要求行为验证码，且不计入失败次数。
	_, err := uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	api := err.(*response.APIError)
	if api.Code != response.CodeCaptchaRequired {
		t.Fatalf("expected CAPTCHA_REQUIRED when captcha is required, got %+v", api)
	}
	details, ok := api.Details.(map[string]any)
	if !ok || len(details["kinds"].([]string)) != 1 || details["kinds"].([]string)[0] != "behavior" {
		t.Fatalf("captcha kinds = %+v", api.Details)
	}
}

func TestLoginSuccessClearsFailures(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	uc, _ := newUsecase(store)
	ctx := authCtx()

	uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "wrong"})
	uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "wrong"})
	_, err := uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	if err != nil {
		t.Fatal(err)
	}
	// 成功后再失败 2 次不应触发验证码（计数已清零）
	for i := 0; i < 2; i++ {
		_, err := uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "wrong"})
		api := err.(*response.APIError)
		if api.Message == "captcha required" {
			t.Fatal("failures not cleared after successful login")
		}
	}
}

func TestRegisterSuccess(t *testing.T) {
	store := newMemUserStore()
	uc, caps := newUsecase(store)
	u, err := uc.Register(authCtx(), usecase.RegisterInput{
		Phone: "13800000001", Email: "A@X.com", Password: "Str0ng!Pass", DisplayName: " 张三 ",
		Captcha: captchaForRegisterBaseline(t, caps),
	})
	if err != nil {
		t.Fatal(err)
	}
	if u.Email != "a@x.com" || u.DisplayName != "张三" || u.Username != "13800000001" {
		t.Fatalf("user = %+v", u)
	}
	if !passwordhash.Default().Verify(u.PasswordHash, "Str0ng!Pass") {
		t.Fatal("password not hashed")
	}
}

func TestRegisterRejectsDuplicate(t *testing.T) {
	store := newMemUserStore()
	uc, caps := newUsecase(store)
	captcha := captchaForRegisterBaseline(t, caps)
	uc.Register(authCtx(), usecase.RegisterInput{Phone: "13800000001", Password: "Str0ng!Pass", Captcha: captcha})
	captcha = captchaForRegisterBaseline(t, caps)
	_, err := uc.Register(authCtx(), usecase.RegisterInput{Phone: "13800000001", Password: "Str0ng!Pass", Captcha: captcha})
	if api, ok := err.(*response.APIError); !ok || api.Code != response.CodeValidation {
		t.Fatalf("expected validation error, got %v", err)
	}
}

// TestRegisterEmailUsernameDoesNotCollide 守护 AUTH-30：邮箱注册用完整邮箱作
// username。旧实现取 @ 前本地部分，alice@a.com 与 alice@b.com 会撞上
// idx_users_tenant_username，注册以 500 收场。
func TestRegisterEmailUsernameDoesNotCollide(t *testing.T) {
	store := newMemUserStore()
	uc, caps := newUsecase(store)

	first, err := uc.Register(authCtx(), usecase.RegisterInput{
		Email: "alice@a.com", Password: "Str0ng!Pass",
		Captcha: captchaForRegisterBaseline(t, caps),
	})
	if err != nil {
		t.Fatalf("first registration: %v", err)
	}
	if first.Username != "alice@a.com" {
		t.Fatalf("username = %q, want the full normalized email", first.Username)
	}

	second, err := uc.Register(authCtx(), usecase.RegisterInput{
		Email: "alice@b.com", Password: "Str0ng!Pass",
		Captcha: captchaForRegisterBaseline(t, caps),
	})
	if err != nil {
		t.Fatalf("same local part on another domain must register: %v", err)
	}
	if second.Username == first.Username {
		t.Fatalf("usernames collided: %q", second.Username)
	}
}

// TestRegisterEmailUsernameFitsColumn 守护列宽：username 是 VARCHAR(64)，
// 超长邮箱必须在列宽内截断，而不是把写入交给数据库报 500。
func TestRegisterEmailUsernameFitsColumn(t *testing.T) {
	store := newMemUserStore()
	uc, caps := newUsecase(store)
	long := strings.Repeat("a", 60) + "@example.com"

	user, err := uc.Register(authCtx(), usecase.RegisterInput{
		Email: long, Password: "Str0ng!Pass",
		Captcha: captchaForRegisterBaseline(t, caps),
	})
	if err != nil {
		t.Fatalf("long email registration: %v", err)
	}
	if got := len([]rune(user.Username)); got > 64 {
		t.Fatalf("username length = %d runes, want <= 64 (column width)", got)
	}
}

// TestRegisterEmailUsernameTakenGetsSuffix：username 已被占用时必须换名而不是
// 撞唯一索引。冲突是内部键事实，不能对外产生一条可区分的响应。
func TestRegisterEmailUsernameTakenGetsSuffix(t *testing.T) {
	store := newMemUserStore()
	store.add(&domain.User{ID: "u_taken", TenantID: "t_1", Username: "alice@a.com", Status: "active"})
	uc, caps := newUsecase(store)

	user, err := uc.Register(authCtx(), usecase.RegisterInput{
		Email: "alice@a.com", Password: "Str0ng!Pass",
		Captcha: captchaForRegisterBaseline(t, caps),
	})
	if err != nil {
		t.Fatalf("registration with taken username: %v", err)
	}
	if user.Username == "alice@a.com" {
		t.Fatalf("username = %q, want a suffixed alternative", user.Username)
	}
	if !strings.HasPrefix(user.Username, "alice@a.com") {
		t.Fatalf("username = %q, want the email prefix preserved", user.Username)
	}
}

// TestRegisterUsernameLookupFailureFailsClosed：探测用户名时存储不可用必须
// 上抛，不能当成「未占用」——那会把冲突推迟到写入，变成 500。
func TestRegisterUsernameLookupFailureFailsClosed(t *testing.T) {
	store := &failingUsernameStore{memUserStore: newMemUserStore()}
	caps := captcha.NewMemoryStore()
	uc := testsupport.AuthUsecase(store, store, caps,
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
		tenantadmission.NewStubAdmission())

	_, err := uc.Register(authCtx(), usecase.RegisterInput{
		Email: "alice@a.com", Password: "Str0ng!Pass",
		Captcha: captchaForRegisterBaseline(t, caps),
	})
	if err == nil || !strings.Contains(err.Error(), "username lookup unavailable") {
		t.Fatalf("username lookup failure = %v, want the store error", err)
	}
	if store.created != 0 {
		t.Fatalf("user was created despite the failed lookup: %d", store.created)
	}
}

// failingUsernameStore 让用户名探测失败，其余能力沿用内存桩。
type failingUsernameStore struct {
	*memUserStore
	created int
}

func (s *failingUsernameStore) GetByUsername(context.Context, string) (*domain.User, error) {
	return nil, errors.New("username lookup unavailable")
}

func (s *failingUsernameStore) Create(ctx context.Context, u *domain.User) error {
	s.created++
	return s.memUserStore.Create(ctx, u)
}

func TestRegisterRejectsWeakPassword(t *testing.T) {
	uc, caps := newUsecase(newMemUserStore())
	_, err := uc.Register(authCtx(), usecase.RegisterInput{
		Phone: "13800000001", Password: "123456",
		Captcha: captchaForRegisterBaseline(t, caps),
	})
	if api, ok := err.(*response.APIError); !ok || api.Code != response.CodeValidation {
		t.Fatalf("expected validation error, got %v", err)
	}
}

func TestRegisterRequiresIdentifier(t *testing.T) {
	uc, _ := newUsecase(newMemUserStore())
	_, err := uc.Register(authCtx(), usecase.RegisterInput{Password: "Str0ng!Pass"})
	if api, ok := err.(*response.APIError); !ok || api.Code != response.CodeValidation {
		t.Fatalf("expected validation error, got %v", err)
	}
}

func TestTermsAcceptanceBlocksLoginUntilAccepted(t *testing.T) {
	store := newMemUserStore()
	user := makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active")
	store.add(user)
	termStore := terms.NewMemoryStore()
	termStore.AddVersions("t_1", domain.TermsVersion{
		ID: "tv_1", TenantID: "t_1", Kind: domain.TermsKindTerms, Version: "1.0",
		Content: "terms", ContentHash: terms.ContentHash("terms"),
		EffectiveAt: time.Now().UTC().Add(-time.Hour),
	})
	termsService := terms.New(termStore)
	uc := usecase.New(usecase.Deps{
		Reader: store, Writer: store, Captchas: captcha.NewGate(captcha.NewMemoryStore()),
		Lockout:   lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
		Admission: tenantadmission.NewStubAdmission(), Challenges: mfachallenge.NewMemoryStore(),
		Factors: testsupport.PasswordTOTPFactors{}, OrgPolicies: testsupport.BaselineOrgPolicy{},
		Terms: termsService,
	})

	_, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	if api, ok := err.(*response.APIError); !ok || api.Code != response.CodeForbidden {
		t.Fatalf("expected terms gate, got %v", err)
	}
	if err := termsService.Accept(authCtx(), "t_1", user.ID, []string{"tv_1"}, "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"}); err != nil {
		t.Fatalf("login after acceptance: %v", err)
	}

	// 回归：条款更新发布 v2 后，未登录用户无需已有 SSO 会话，可在 Login 时显式携带
	// terms_version_ids 完成同意并解锁登录；且非密码入口（Passkey/联邦）在未同意前同样被拒。
	termStore.AddVersions("t_1", domain.TermsVersion{
		ID: "tv_2", TenantID: "t_1", Kind: domain.TermsKindTerms, Version: "2.0",
		Content: "terms v2", ContentHash: terms.ContentHash("terms v2"),
		EffectiveAt: time.Now().UTC().Add(-time.Minute),
	})
	if _, err := uc.Completion().Finish(authCtx(),
		authn.NewContext("t_1", user.ID, user.CredentialVersion, time.Now().UTC(), authn.MethodWebAuthn), nil); err == nil {
		t.Fatal("passkey/federated completion must be blocked when updated terms are not accepted")
	}
	if _, err := uc.Login(authCtx(), usecase.LoginInput{
		Identifier: "13800000001", Password: "Str0ng!Pass", TermsVersionIDs: []string{"tv_2"},
	}); err != nil {
		t.Fatalf("login with explicit terms_version_ids must succeed: %v", err)
	}
}

func TestRegisterRequiresAllActiveTermsVersions(t *testing.T) {
	store := newMemUserStore()
	termStore := terms.NewMemoryStore()
	termStore.AddVersions("t_1", domain.TermsVersion{
		ID: "tv_1", TenantID: "t_1", Kind: domain.TermsKindPrivacy, Version: "1.0",
		Content: "privacy", ContentHash: terms.ContentHash("privacy"),
		EffectiveAt: time.Now().UTC().Add(-time.Hour),
	})
	caps := captcha.NewMemoryStore()
	uc := usecase.New(usecase.Deps{
		Reader: store, Writer: store, Captchas: captcha.NewGate(caps),
		Lockout:   lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
		Admission: tenantadmission.NewStubAdmission(), Challenges: mfachallenge.NewMemoryStore(),
		Factors: testsupport.PasswordTOTPFactors{}, OrgPolicies: testsupport.BaselineOrgPolicy{},
		Terms: terms.New(termStore),
	})
	_, err := uc.Register(authCtx(), usecase.RegisterInput{
		Phone: "13800000001", Password: "Str0ng!Pass",
		Captcha: captchaForRegisterBaseline(t, caps),
	})
	if err == nil {
		t.Fatal("registration without terms acceptance succeeded")
	}
	if _, err := uc.Register(authCtx(), usecase.RegisterInput{
		Phone: "13800000002", Password: "Str0ng!Pass", TermsVersionIDs: []string{"tv_1"},
		Captcha: captchaForRegisterBaseline(t, caps),
	}); err != nil {
		t.Fatalf("registration with acceptance: %v", err)
	}
}

func TestLoginValidation(t *testing.T) {
	uc, _ := newUsecase(newMemUserStore())
	_, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "", Password: "x"})
	if api, ok := err.(*response.APIError); !ok || api.Code != response.CodeValidation {
		t.Fatalf("expected validation error, got %v", err)
	}
}

// countingUserStore 记录 UserReader 调用次数，用于证明跨区拒绝不产生任何用户查询副作用。
type countingUserStore struct {
	*memUserStore
	reads       int
	existsCalls int
}

func (s *countingUserStore) GetByPhone(ctx context.Context, v string) (*domain.User, error) {
	s.reads++
	return s.memUserStore.GetByPhone(ctx, v)
}
func (s *countingUserStore) GetByEmail(ctx context.Context, v string) (*domain.User, error) {
	s.reads++
	return s.memUserStore.GetByEmail(ctx, v)
}
func (s *countingUserStore) GetByUsername(ctx context.Context, v string) (*domain.User, error) {
	s.reads++
	return s.memUserStore.GetByUsername(ctx, v)
}
func (s *countingUserStore) GetByID(ctx context.Context, v string) (*domain.User, error) {
	s.reads++
	return s.memUserStore.GetByID(ctx, v)
}
func (s *countingUserStore) ExistsByPhone(ctx context.Context, v string) (bool, error) {
	s.existsCalls++
	s.reads++
	return s.memUserStore.ExistsByPhone(ctx, v)
}
func (s *countingUserStore) ExistsByEmail(ctx context.Context, v string) (bool, error) {
	s.existsCalls++
	s.reads++
	return s.memUserStore.ExistsByEmail(ctx, v)
}

// countingLockStore 记录锁定后端访问次数，用于证明准入拒绝时下游未被触达。
type countingLockStore struct {
	inner lockout.Backend
	gets  int
}

func (s *countingLockStore) Load(ctx context.Context, key string) (lockout.State, time.Time, error) {
	s.gets++
	return s.inner.Load(ctx, key)
}

func (s *countingLockStore) LoadMany(ctx context.Context, keys []string) ([]lockout.State, time.Time, error) {
	s.gets++
	return s.inner.LoadMany(ctx, keys)
}

func (s *countingLockStore) CompareAndSwap(ctx context.Context, key, expectedToken string, next lockout.State, expiresAt time.Time) (bool, error) {
	s.gets++
	return s.inner.CompareAndSwap(ctx, key, expectedToken, next, expiresAt)
}

func (s *countingLockStore) Clear(ctx context.Context, key string) error {
	s.gets++
	return s.inner.Clear(ctx, key)
}

// TestLoginDeniedByAdmission 证明链路 A 的 403 原样上抛，且 UserReader 未被触碰。
func TestLoginDeniedByAdmission(t *testing.T) {
	store := &countingUserStore{memUserStore: newMemUserStore()}
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.RegionDenial())
	uc := testsupport.AuthUsecase(store, store, newCaptchaStore(), newLockService(), stub)

	_, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeForbidden {
		t.Fatalf("expected FORBIDDEN, got %v", err)
	}
	if store.reads != 0 {
		t.Fatalf("denied login queried user store %d times", store.reads)
	}
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", stub.CallCount())
	}
}

// TestRegisterDeniedByAdmission 证明注册同样被准入 seam 阻断。
func TestRegisterDeniedByAdmission(t *testing.T) {
	store := &countingUserStore{memUserStore: newMemUserStore()}
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.RegionDenial())
	uc := testsupport.AuthUsecase(store, store, newCaptchaStore(), newLockService(), stub)

	_, err := uc.Register(authCtx(), usecase.RegisterInput{Phone: "13800000001", Password: "Str0ng!Pass"})
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeForbidden {
		t.Fatalf("expected FORBIDDEN, got %v", err)
	}
	if store.reads != 0 {
		t.Fatalf("denied register queried user store %d times", store.reads)
	}
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", stub.CallCount())
	}
}

// TestLoginFailsClosedOnAdmissionUnavailable 状态不可用时同样不能降级放行：
// 503 原样上抛，且 lockout 与 UserReader 的调用计数必须为 0（准入先于一切下游）。
func TestLoginFailsClosedOnAdmissionUnavailable(t *testing.T) {
	store := &countingUserStore{memUserStore: newMemUserStore()}
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	locks := &countingLockStore{inner: lockout.NewMemoryBackend()}
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.UnavailableDenial())
	uc := testsupport.AuthUsecase(store, store, newCaptchaStore(),
		lockout.NewService(locks, lockout.DefaultRetention), stub)

	_, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	api, ok := err.(*response.APIError)
	if !ok || api.Code != tenantadmission.CodeStateUnavailable {
		t.Fatalf("expected STATE_UNAVAILABLE, got %v", err)
	}
	if store.reads != 0 {
		t.Fatalf("denied login queried user store %d times", store.reads)
	}
	if locks.gets != 0 {
		t.Fatalf("denied login touched lockout store %d times", locks.gets)
	}
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", stub.CallCount())
	}
}

// TestLoginUsesAdmittedConfig 成功的配置必须来自已准入上下文（而非第二个读取入口）。
func TestLoginUsesAdmittedConfig(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	cfg := domain.DefaultTenantConfig()
	cfg.Login.BehaviorCaptchaAfter = 1
	cfg.Auth.CaptchaBehaviorEnabled = true
	stub := tenantadmission.NewStubAdmission()
	stub.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	uc := testsupport.AuthUsecase(store, store, newCaptchaStore(), newLockService(), stub)

	ctx := authCtx()
	if _, err := uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "wrong"}); err == nil {
		t.Fatal("first wrong password should fail")
	}
	_, err := uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeCaptchaRequired {
		t.Fatalf("admitted captcha policy not applied: %v", err)
	}
	if stub.CallCount() != 2 {
		t.Fatalf("admission calls = %d, want 2", stub.CallCount())
	}
}

// TestRegisterDisabledSkipsExistenceProbe 守护 C11：AllowRegister 必须先于任何
// ExistsBy* 探测；否则关闭注册时「已存在」返回 VALIDATION、「不存在」返回 FORBIDDEN，
// 形成账号枚举 oracle。修复后两次响应必须完全一致，且存在性探测次数为 0。
func TestRegisterDisabledSkipsExistenceProbe(t *testing.T) {
	store := &countingUserStore{memUserStore: newMemUserStore()}
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.AllowRegister = false
	stub := tenantadmission.NewStubAdmission()
	stub.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	uc := testsupport.AuthUsecase(store, store, newCaptchaStore(), newLockService(), stub)

	_, errExisting := uc.Register(authCtx(), usecase.RegisterInput{Phone: "13800000001", Password: "Str0ng!Pass"})
	_, errNew := uc.Register(authCtx(), usecase.RegisterInput{Phone: "13900000002", Password: "Str0ng!Pass"})

	api1, ok1 := errExisting.(*response.APIError)
	api2, ok2 := errNew.(*response.APIError)
	if !ok1 || !ok2 || api1.Code != response.CodeForbidden || api1.Code != api2.Code || api1.Message != api2.Message {
		t.Fatalf("disabled registration leaked existence: %+v vs %+v", errExisting, errNew)
	}
	if store.existsCalls != 0 {
		t.Fatalf("disabled registration probed existence %d times, want 0", store.existsCalls)
	}
	if store.reads != 0 {
		t.Fatalf("disabled registration read user store %d times, want 0", store.reads)
	}
	if stub.CallCount() != 2 {
		t.Fatalf("admission calls = %d, want 2", stub.CallCount())
	}
}

// TestLockoutUsesTenantLoginPolicy 证明登录锁定阈值来自租户 LoginPolicy，
// 而非进程级全局默认（此前配置 API 可写但运行期不读）。
func TestLockoutUsesTenantLoginPolicy(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))

	cfg := domain.DefaultTenantConfig()
	cfg.Login.MaxFailures = 2
	cfg.Login.LockMinutes = 5
	cfg.Login.BackoffFactor = 1
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	uc := testsupport.AuthUsecase(store, store, captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), adm)

	wrong := usecase.LoginInput{Identifier: "13800000001", Password: "WrongPass123!"}
	for i := 1; i <= 2; i++ {
		_, err := uc.Login(authCtx(), wrong)
		if err == nil {
			t.Fatalf("wrong password %d should fail", i)
		}
	}
	// 第 3 次即使密码正确也被锁定（默认策略 5 次不会锁，证明租户策略生效）。
	_, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	if err == nil {
		t.Fatal("account should be locked after tenant max_failures=2")
	}
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeAccountLocked {
		t.Fatalf("want ACCOUNT_LOCKED, got %v", err)
	}
	if apiErr.Details != nil {
		t.Fatalf("locked login must not return locked_until to unauthenticated callers: %+v", apiErr.Details)
	}
}

// selectiveFailureBackend 让指定操作失败，其余走内存实现。
type selectiveFailureBackend struct {
	inner     lockout.Backend
	failWrite bool
	failClear bool
}

func (b selectiveFailureBackend) Load(ctx context.Context, key string) (lockout.State, time.Time, error) {
	return b.inner.Load(ctx, key)
}

func (b selectiveFailureBackend) LoadMany(ctx context.Context, keys []string) ([]lockout.State, time.Time, error) {
	return b.inner.LoadMany(ctx, keys)
}

func (b selectiveFailureBackend) CompareAndSwap(ctx context.Context, key, token string, next lockout.State, expiresAt time.Time) (bool, error) {
	if b.failWrite {
		return false, errors.New("lockout write unavailable")
	}
	return b.inner.CompareAndSwap(ctx, key, token, next, expiresAt)
}

func (b selectiveFailureBackend) Clear(ctx context.Context, key string) error {
	if b.failClear {
		return errors.New("lockout clear unavailable")
	}
	return b.inner.Clear(ctx, key)
}

func admittedUsecase(users *memUserStore, backend lockout.Backend) *usecase.AuthUsecase {
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(domain.DefaultTenantConfig(), "", 1))
	return testsupport.AuthUsecase(users, users, newCaptchaStore(),
		lockout.NewService(backend, lockout.DefaultRetention), adm)
}

// TestLoginFailsClosedWhenLockoutWriteFails：计数写失败不能再被吞掉，
// 且账号存在/不存在都得到同一条 503，不形成新的枚举 oracle。
func TestLoginFailsClosedWhenLockoutWriteFails(t *testing.T) {
	backend := selectiveFailureBackend{inner: lockout.NewMemoryBackend(), failWrite: true}
	withUser := newMemUserStore()
	withUser.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	cases := []struct {
		name  string
		users *memUserStore
	}{
		{"existing", withUser},
		{"missing", newMemUserStore()},
	}
	var first *response.APIError
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			uc := admittedUsecase(tc.users, backend)
			_, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "wrong"})
			api, ok := err.(*response.APIError)
			if !ok || api.Code != response.CodeStateUnavailable || api.HTTPStatus != http.StatusServiceUnavailable {
				t.Fatalf("lockout write failure must be 503, got %v", err)
			}
			if first == nil {
				first = api
			} else if first.Code != api.Code || first.Message != api.Message {
				t.Fatalf("existence leaked through lockout failure: %+v vs %+v", first, api)
			}
		})
	}
}

// TestLoginFailsClosedWhenLockoutClearFails：成功认证后的清零失败不能静默，
// 否则用户拿到凭据却仍被旧失败计数锁住。
func TestLoginFailsClosedWhenLockoutClearFails(t *testing.T) {
	users := newMemUserStore()
	users.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	uc := admittedUsecase(users, selectiveFailureBackend{
		inner: lockout.NewMemoryBackend(), failClear: true,
	})
	_, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeStateUnavailable || api.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("lockout clear failure must be 503, got %v", err)
	}
}

// TestLoginRecordsLastLogin 证明登录成功经 Authority seam 写入最近登录时间。
func TestLoginRecordsLastLogin(t *testing.T) {
	store := newMemUserStore()
	u := makeUser("13800000088", "loginstamp@x.com", "Str0ng!Pass", domain.AccountActive)
	store.add(u)
	uc := testsupport.AuthUsecase(store, store, captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
		tenantadmission.NewStubAdmission())
	result, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "loginstamp@x.com", Password: "Str0ng!Pass"})
	if err != nil {
		t.Fatal(err)
	}
	if store.loginCalls != 1 {
		t.Fatalf("record login calls = %d, want 1", store.loginCalls)
	}
	stored := store.byID[u.ID]
	if stored.LastLoginAt == nil || !stored.LastLoginAt.Equal(result.Context.AuthTime) {
		t.Fatalf("last_login_at = %v, want auth_time %v", stored.LastLoginAt, result.Context.AuthTime)
	}
}

// 回归：RequireVerifiedEmail 开启时，未验证邮箱不得进入 MFA 挑战、不得写 last_login_at、不得清锁。
func TestLoginUnverifiedEmailShortCircuitsBeforeMFAAndStateWrites(t *testing.T) {
	store := newMemUserStore()
	u := makeUser("13800000089", "unverified@x.com", "Str0ng!Pass", domain.AccountActive)
	u.EmailVerifiedAt = nil
	u.MFARequired = true
	store.add(u)

	cfg := domain.DefaultTenantConfig()
	cfg.Auth.RequireVerifiedEmail = true
	cfg.Auth.RequireMFA = true
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	uc := testsupport.AuthUsecase(store, store, captcha.NewMemoryStore(),
		lockout.NewService(selectiveFailureBackend{inner: lockout.NewMemoryBackend(), failClear: true}, lockout.DefaultRetention),
		adm)
	result, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "unverified@x.com", Password: "Str0ng!Pass"})
	if err != nil {
		t.Fatalf("expected NeedsEmailVerification result before MFA/clear, got err %v", err)
	}
	if result == nil || !result.NeedsEmailVerification {
		t.Fatalf("expected NeedsEmailVerification=true, got %+v", result)
	}
	if store.loginCalls != 0 {
		t.Fatalf("blocked unverified login must not record last_login_at, calls=%d", store.loginCalls)
	}
}
