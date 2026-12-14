package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"golang.org/x/crypto/bcrypt"
)

type memStore struct {
	byPhone map[string]*domain.User
	byEmail map[string]*domain.User
	byName  map[string]*domain.User
	byID    map[string]*domain.User
}

func newMemStore() *memStore {
	return &memStore{map[string]*domain.User{}, map[string]*domain.User{}, map[string]*domain.User{}, map[string]*domain.User{}}
}

func (s *memStore) add(u *domain.User) {
	if u.CredentialVersion == 0 {
		u.CredentialVersion = 1
	}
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
func (s *memStore) GetByPhone(ctx context.Context, v string) (*domain.User, error) {
	if u, ok := s.byPhone[v]; ok {
		return u, nil
	}
	return nil, errNotFound
}
func (s *memStore) GetByEmail(ctx context.Context, v string) (*domain.User, error) {
	if u, ok := s.byEmail[v]; ok {
		return u, nil
	}
	return nil, errNotFound
}
func (s *memStore) GetByUsername(ctx context.Context, v string) (*domain.User, error) {
	if u, ok := s.byName[v]; ok {
		return u, nil
	}
	return nil, errNotFound
}
func (s *memStore) GetByID(ctx context.Context, v string) (*domain.User, error) {
	if u, ok := s.byID[v]; ok {
		return u, nil
	}
	return nil, errNotFound
}
func (s *memStore) GetByIDs(ctx context.Context, ids []string) (map[string]*domain.User, error) {
	out := make(map[string]*domain.User, len(ids))
	for _, id := range ids {
		if u, ok := s.byID[id]; ok {
			out[id] = u
		}
	}
	return out, nil
}
func (s *memStore) ExistsByPhone(ctx context.Context, v string) (bool, error) {
	_, ok := s.byPhone[v]
	return ok, nil
}
func (s *memStore) ExistsByEmail(ctx context.Context, v string) (bool, error) {
	_, ok := s.byEmail[v]
	return ok, nil
}
func (s *memStore) Create(ctx context.Context, u *domain.User) error { s.add(u); return nil }
func (s *memStore) RecordLogin(ctx context.Context, tenantID, userID string, at time.Time) error {
	if u, ok := s.byID[userID]; ok {
		u.LastLoginAt = &at
	}
	return nil
}
func (s *memStore) UpdatePasswordHash(ctx context.Context, tenantID, userID, passwordHash string) error {
	u, ok := s.byID[userID]
	if !ok {
		return errNotFound
	}
	u.PasswordHash = passwordHash
	return nil
}

func (s *memStore) UpdatePasswordWithHistory(ctx context.Context, tenantID, userID, _, newHash string, _ int) error {
	if err := s.UpdatePasswordHash(ctx, tenantID, userID, newHash); err != nil {
		return err
	}
	s.byID[userID].CredentialVersion++
	return nil
}

func (s *memStore) UpdateEmailVerified(_ context.Context, _ string, userID, email string) error {
	u, ok := s.byID[userID]
	if !ok {
		return errNotFound
	}
	u.Email = email
	now := time.Now()
	u.EmailVerifiedAt = &now
	return nil
}

// errNotFound 与生产 UserReader 共用哨兵，恢复模块据此区分「账号不存在」与存储故障。
var errNotFound = usecase.ErrUserNotFound

func newTestRouter(store *memStore, opts ...testsupport.AuthRouterOptions) *handler.Router {
	r, _ := newTestRouterWithCaptcha(store, opts...)
	return r
}

func newTestRouterWithCaptcha(store *memStore, opts ...testsupport.AuthRouterOptions) (*handler.Router, captcha.Store) {
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	uc := testsupport.AuthUsecase(store, store, caps, lock, tenantadmission.NewStubAdmission())
	return testsupport.AuthRouter(uc, ratelimit.NewNoop(), opts...), caps
}

// imageCaptchaFields 给高风险入口准备一份图像答案（测试基线两种验证码都关闭，
// 服务端按 fail-closed 要求图像挑战）。挑战绑定签发租户，因此与请求头一致。
func imageCaptchaFields(t *testing.T, caps captcha.Store) string {
	t.Helper()
	id := "cap-register"
	scope := captcha.Scope{TenantID: "t_1", Kind: captcha.KindImage}
	if err := caps.Save(context.Background(), id, scope, "ABCD", time.Minute); err != nil {
		t.Fatal(err)
	}
	return `,"captcha_id":"` + id + `","captcha_answer":"ABCD"`
}

func doJSON(t *testing.T, h http.Handler, method, path, body, tenant string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body == "" {
		reader = bytes.NewReader(nil)
	} else {
		reader = bytes.NewReader([]byte(body))
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	if tenant != "" {
		req.Header.Set("X-Tenant-ID", tenant)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func addUser(store *memStore, phone, password string) *domain.User {
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), 12)
	u := &domain.User{ID: "u1", TenantID: "t_1", Phone: phone, Username: phone, PasswordHash: string(hash), Status: "active", CredentialVersion: 1}
	store.add(u)
	return u
}

func TestLoginEndpointSuccess(t *testing.T) {
	store := newMemStore()
	addUser(store, "13800000001", "Str0ng!Pass")
	w := doJSON(t, newTestRouter(store), "POST", "/api/v1/auth/login",
		`{"identifier":"13800000001","password":"Str0ng!Pass"}`, "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var env response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if !env.Success {
		t.Fatalf("success false: %s", w.Body.String())
	}
	data := env.Data.(map[string]any)
	if data["user_id"] != "u1" {
		t.Fatalf("data = %v", data)
	}
}

func TestLoginEndpointWrongPassword(t *testing.T) {
	store := newMemStore()
	addUser(store, "13800000001", "Str0ng!Pass")
	w := doJSON(t, newTestRouter(store), "POST", "/api/v1/auth/login",
		`{"identifier":"13800000001","password":"wrong"}`, "t_1")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", w.Code)
	}
}

func TestLoginEndpointRequiresTenant(t *testing.T) {
	store := newMemStore()
	addUser(store, "13800000001", "Str0ng!Pass")
	w := doJSON(t, newTestRouter(store), "POST", "/api/v1/auth/login",
		`{"identifier":"13800000001","password":"Str0ng!Pass"}`, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", w.Code)
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Error.Code != response.CodeTenantMissing {
		t.Fatalf("code = %q", env.Error.Code)
	}
}

func TestRegisterEndpoint(t *testing.T) {
	store := newMemStore()
	r, caps := newTestRouterWithCaptcha(store)
	w := doJSON(t, r, "POST", "/api/v1/auth/register",
		`{"phone":"13800000001","email":"a@x.com","password":"Str0ng!Pass","display_name":"张三"`+
			imageCaptchaFields(t, caps)+`}`, "t_1")
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if store.byPhone["13800000001"] == nil {
		t.Fatal("user not created in store")
	}
}

func TestRegisterEndpointWeakPassword(t *testing.T) {
	store := newMemStore()
	r, caps := newTestRouterWithCaptcha(store)
	w := doJSON(t, r, "POST", "/api/v1/auth/register",
		`{"phone":"13800000001","password":"123456"`+imageCaptchaFields(t, caps)+`}`, "t_1")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", w.Code)
	}
}

func TestInvalidJSON(t *testing.T) {
	w := doJSON(t, newTestRouter(newMemStore()), "POST", "/api/v1/auth/login", `{bad json`, "t_1")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", w.Code)
	}
}
