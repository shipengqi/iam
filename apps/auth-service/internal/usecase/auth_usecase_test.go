package usecase_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"golang.org/x/crypto/bcrypt"
)

// --- 内存 UserReader/Writer 桩 ---

type memUserStore struct {
	byPhone map[string]*domain.User
	byEmail map[string]*domain.User
	byName  map[string]*domain.User
	byID    map[string]*domain.User
}

func newMemUserStore() *memUserStore {
	return &memUserStore{
		byPhone: map[string]*domain.User{}, byEmail: map[string]*domain.User{},
		byName: map[string]*domain.User{}, byID: map[string]*domain.User{},
	}
}

func (s *memUserStore) add(u *domain.User) {
	s.byID[u.ID] = u
	if u.Phone != "" { s.byPhone[u.Phone] = u }
	if u.Email != "" { s.byEmail[u.Email] = u }
	if u.Username != "" { s.byName[u.Username] = u }
}

func (s *memUserStore) GetByPhone(ctx context.Context, v string) (*domain.User, error) {
	if u, ok := s.byPhone[v]; ok { return u, nil }
	return nil, errNotFound
}
func (s *memUserStore) GetByEmail(ctx context.Context, v string) (*domain.User, error) {
	if u, ok := s.byEmail[v]; ok { return u, nil }
	return nil, errNotFound
}
func (s *memUserStore) GetByUsername(ctx context.Context, v string) (*domain.User, error) {
	if u, ok := s.byName[v]; ok { return u, nil }
	return nil, errNotFound
}
func (s *memUserStore) GetByID(ctx context.Context, v string) (*domain.User, error) {
	if u, ok := s.byID[v]; ok { return u, nil }
	return nil, errNotFound
}
func (s *memUserStore) ExistsByPhone(ctx context.Context, v string) (bool, error) {
	_, ok := s.byPhone[v]; return ok, nil
}
func (s *memUserStore) ExistsByEmail(ctx context.Context, v string) (bool, error) {
	_, ok := s.byEmail[v]; return ok, nil
}
func (s *memUserStore) Create(ctx context.Context, u *domain.User) error {
	s.add(u)
	return nil
}

var errNotFound = &nfError{}
type nfError struct{}
func (*nfError) Error() string { return "not found" }

func makeUser(phone, email, password, status string) *domain.User {
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), 12)
	return &domain.User{
		ID: "u1", TenantID: "t_1", Phone: phone, Email: email,
		Username: phone, PasswordHash: string(hash), Status: status,
	}
}

func newUsecase(store *memUserStore) *usecase.AuthUsecase {
	return usecase.NewAuthUsecase(store, store, captcha.NewMemoryStore(), lockout.NewService(lockout.NewMemoryStore(), lockout.DefaultPolicy()))
}

func authCtx() context.Context { return domain.WithTenant(context.Background(), "t_1") }

func TestLoginSuccessByPhone(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	uc := newUsecase(store)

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
	uc := newUsecase(store)
	result, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "A@X.COM", Password: "Str0ng!Pass"})
	if err != nil || result.User.Email != "a@x.com" {
		t.Fatalf("login by email: %+v %v", result, err)
	}
}

func TestLoginWrongPasswordSameError(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	uc := newUsecase(store)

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
	uc := newUsecase(store)
	_, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	api := err.(*response.APIError)
	if api.Message != "invalid identifier or password" {
		t.Fatalf("suspended user error leaked: %s", api.Message)
	}
}

func TestLoginLocksAfterFailures(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	// 关闭验证码要求，专注测锁定逻辑
	uc := usecase.NewAuthUsecase(store, store, captcha.NewMemoryStore(), lockout.NewService(lockout.NewMemoryStore(), lockout.DefaultPolicy()))
	uc.SetCaptchaAfter(0)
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
	if api.Code != response.CodeForbidden {
		t.Fatalf("expected FORBIDDEN (locked), got %+v", api)
	}
}

func TestLoginCaptchasAfterFailures(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	uc := newUsecase(store)
	ctx := authCtx()

	// 前 3 次失败
	for i := 0; i < 3; i++ {
		uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "wrong"})
	}
	// 第 4 次要求验证码
	_, err := uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	api := err.(*response.APIError)
	if api.Message != "captcha required" {
		t.Fatalf("expected captcha required, got %+v", api)
	}
}

func TestLoginSuccessClearsFailures(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	uc := newUsecase(store)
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
	uc := newUsecase(store)
	u, err := uc.Register(authCtx(), usecase.RegisterInput{
		Phone: "13800000001", Email: "A@X.com", Password: "Str0ng!Pass", DisplayName: " 张三 ",
	})
	if err != nil {
		t.Fatal(err)
	}
	if u.Email != "a@x.com" || u.DisplayName != "张三" || u.Username != "13800000001" {
		t.Fatalf("user = %+v", u)
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte("Str0ng!Pass")) != nil {
		t.Fatal("password not hashed")
	}
}

func TestRegisterRejectsDuplicate(t *testing.T) {
	store := newMemUserStore()
	uc := newUsecase(store)
	uc.Register(authCtx(), usecase.RegisterInput{Phone: "13800000001", Password: "Str0ng!Pass"})
	_, err := uc.Register(authCtx(), usecase.RegisterInput{Phone: "13800000001", Password: "Str0ng!Pass"})
	if api, ok := err.(*response.APIError); !ok || api.Code != response.CodeValidation {
		t.Fatalf("expected validation error, got %v", err)
	}
}

func TestRegisterRejectsWeakPassword(t *testing.T) {
	uc := newUsecase(newMemUserStore())
	_, err := uc.Register(authCtx(), usecase.RegisterInput{Phone: "13800000001", Password: "123456"})
	if api, ok := err.(*response.APIError); !ok || api.Code != response.CodeValidation {
		t.Fatalf("expected validation error, got %v", err)
	}
}

func TestRegisterRequiresIdentifier(t *testing.T) {
	uc := newUsecase(newMemUserStore())
	_, err := uc.Register(authCtx(), usecase.RegisterInput{Password: "Str0ng!Pass"})
	if api, ok := err.(*response.APIError); !ok || api.Code != response.CodeValidation {
		t.Fatalf("expected validation error, got %v", err)
	}
}

func TestLoginValidation(t *testing.T) {
	uc := newUsecase(newMemUserStore())
	_, err := uc.Login(authCtx(), usecase.LoginInput{Identifier: "", Password: "x"})
	if api, ok := err.(*response.APIError); !ok || api.Code != response.CodeValidation {
		t.Fatalf("expected validation error, got %v", err)
	}
}
