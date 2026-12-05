package accountrecovery

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

type allowThrottle struct{}

func (allowThrottle) Allow(context.Context, string, string) (bool, error) { return true, nil }

type allowCaptcha struct{}

func (allowCaptcha) Check(context.Context, *tenantadmission.Admission, captcha.Input) error { return nil }

func resetReq(identifier string) ResetRequest {
	return ResetRequest{Identifier: identifier, Captcha: captcha.Input{ID: "valid", Text: "ABCD"}}
}

type testUsers struct {
	byID    map[string]*domain.User
	byMail  map[string]*domain.User
	byPhone map[string]*domain.User
	byName  map[string]*domain.User
}

func newTestUsers() *testUsers {
	return &testUsers{map[string]*domain.User{}, map[string]*domain.User{}, map[string]*domain.User{}, map[string]*domain.User{}}
}

func (s *testUsers) add(u *domain.User) {
	s.byID[u.ID] = u
	if u.Email != "" {
		s.byMail[u.Email] = u
	}
	if u.Phone != "" {
		s.byPhone[u.Phone] = u
	}
	if u.Username != "" {
		s.byName[u.Username] = u
	}
}

func (s *testUsers) GetByEmail(_ context.Context, v string) (*domain.User, error) {
	if u, ok := s.byMail[v]; ok {
		return u, nil
	}
	return nil, usecase.ErrUserNotFound
}

func (s *testUsers) GetByPhone(_ context.Context, v string) (*domain.User, error) {
	if u, ok := s.byPhone[v]; ok {
		return u, nil
	}
	return nil, usecase.ErrUserNotFound
}

func (s *testUsers) GetByUsername(_ context.Context, v string) (*domain.User, error) {
	if u, ok := s.byName[v]; ok {
		return u, nil
	}
	return nil, usecase.ErrUserNotFound
}

func (s *testUsers) GetByID(_ context.Context, id string) (*domain.User, error) {
	if u, ok := s.byID[id]; ok {
		return u, nil
	}
	return nil, usecase.ErrUserNotFound
}

func (s *testUsers) UpdatePasswordHash(_ context.Context, _ string, userID, hash string) error {
	u, ok := s.byID[userID]
	if !ok {
		return errors.New("not found")
	}
	u.PasswordHash = hash
	return nil
}

func (s *testUsers) UpdatePasswordWithHistory(_ context.Context, _, userID, _, newHash string, _ int) error {
	return s.UpdatePasswordHash(context.Background(), "", userID, newHash)
}

func (s *testUsers) UpdateEmailVerified(_ context.Context, _ string, userID, email string) error {
	u, ok := s.byID[userID]
	if !ok {
		return errors.New("not found")
	}
	u.Email = email
	now := time.Now()
	u.EmailVerifiedAt = &now
	return nil
}

func activeUser(id, email string, password string) *domain.User {
	hash, _ := passwordhash.Default().Hash(password)
	now := time.Now()
	return &domain.User{ID: id, Email: email, Username: strings.Split(email, "@")[0], PasswordHash: hash, Status: "active", EmailVerifiedAt: &now}
}

func newTestService(users *testUsers) (*Service, *mail.NoopMailer, *MemoryStore, *platformcred.MemorySink) {
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(domain.DefaultTenantConfig(), "", 1))
	return newTestServiceWithAdmission(users, adm)
}

// newTestServiceWithAdmission 用给定准入实现构造服务：admission 是构造必需依赖，
// 不再有可选注入 setter。
func newTestServiceWithAdmission(users *testUsers, admission tenantadmission.TenantAdmission) (*Service, *mail.NoopMailer, *MemoryStore, *platformcred.MemorySink) {
	mailer := &mail.NoopMailer{}
	store := NewMemoryStore()
	sink := platformcred.NewMemorySink()
	revocation := platformcred.New(sink, platformcred.NewMemoryReporter(), time.Hour)
	svc := NewService(Deps{
		Users: users, Writer: users, Store: store, Throttle: allowThrottle{},
		Captchas: allowCaptcha{}, Mailer: mailer, Admission: admission,
		Revocation: revocation, PagesURL: "http://localhost:5173",
		Auditor: notify.NewAuditor(&notify.NoopQueue{}),
		Renderer: mail.NewTemplateRenderer(), Brands: tenantbranding.StaticReader{Config: tenantbranding.Default("t1")},
	})
	return svc, mailer, store, sink
}

func TestRequestResetSendsEmailAndStoresHash(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, mailer, _, _ := newTestService(users)

	ctx := domain.WithTenant(context.Background(), "t1")
	if err := svc.RequestReset(ctx, resetReq("alice@example.com")); err != nil {
		t.Fatalf("RequestReset: %v", err)
	}
	if mailer.Count() != 1 {
		t.Fatalf("expected 1 email, got %d", mailer.Count())
	}
	if !strings.Contains(mailer.Messages[0].Body, "token=") {
		t.Fatal("email body missing reset token link")
	}
}

func TestRequestResetNoEnumeration(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, mailer, _, _ := newTestService(users)
	ctx := domain.WithTenant(context.Background(), "t1")

	if err := svc.RequestReset(ctx, resetReq("nobody@example.com")); err != nil {
		t.Fatalf("unknown account should not error: %v", err)
	}
	if mailer.Count() != 0 {
		t.Fatalf("unknown account must not send email, got %d", mailer.Count())
	}
}

// saveCountingStore 记录令牌写入次数，用于证明准入拒绝不会触碰存储。
type saveCountingStore struct {
	Store
	saves int
	ttl   time.Duration
}

func (s *saveCountingStore) Issue(ctx context.Context, tenantID string, p Purpose, tokenHash, userID string, ttl time.Duration) error {
	s.saves++
	s.ttl = ttl
	return s.Store.Issue(ctx, tenantID, p, tokenHash, userID, ttl)
}

// ttlService 用给定租户配置构造服务，返回能观察实际写入 TTL 的 store。
func ttlService(t *testing.T, cfg domain.TenantConfig) (*Service, *saveCountingStore, *mail.NoopMailer) {
	t.Helper()
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	mailer := &mail.NoopMailer{}
	store := &saveCountingStore{Store: NewMemoryStore()}
	revocation := platformcred.New(platformcred.NewMemorySink(), platformcred.NewMemoryReporter(), time.Hour)
	return NewService(Deps{
		Users: users, Writer: users, Store: store, Throttle: allowThrottle{},
		Captchas: allowCaptcha{}, Mailer: mailer, Admission: adm, Revocation: revocation,
		PagesURL: "http://localhost:5173", 		Auditor: notify.NewAuditor(&notify.NoopQueue{}), Renderer: mail.NewTemplateRenderer(),
		Brands: tenantbranding.StaticReader{Config: tenantbranding.Default("t1")},
	}), store, mailer
}

// 重置令牌 TTL 必须来自租户配置，且邮件文案与实际 TTL 一致。
func TestRequestResetUsesAdmittedResetTTL(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Password.ResetTokenTTLMinutes = 30
	svc, store, mailer := ttlService(t, cfg)

	if err := svc.RequestReset(domain.WithTenant(context.Background(), "t1"), resetReq("alice@example.com")); err != nil {
		t.Fatalf("RequestReset: %v", err)
	}
	if store.ttl != 30*time.Minute {
		t.Fatalf("stored TTL = %v, want 30m", store.ttl)
	}
	if mailer.Count() != 1 {
		t.Fatalf("expected 1 email, got %d", mailer.Count())
	}
	if !strings.Contains(mailer.Messages[0].Body, "30 分钟") {
		t.Fatalf("email copy must state the effective TTL:\n%s", mailer.Messages[0].Body)
	}
}

// 配置缺字段（TTL 为 0）时回落到 DefaultTTL，行为与引入配置前一致。
func TestRequestResetFallsBackToDefaultTTL(t *testing.T) {
	svc, store, mailer := ttlService(t, domain.TenantConfig{})

	if err := svc.RequestReset(domain.WithTenant(context.Background(), "t1"), resetReq("alice@example.com")); err != nil {
		t.Fatalf("RequestReset: %v", err)
	}
	if store.ttl != DefaultTTL {
		t.Fatalf("stored TTL = %v, want %v", store.ttl, DefaultTTL)
	}
	if !strings.Contains(mailer.Messages[0].Body, "15 分钟") {
		t.Fatalf("email copy must state the default TTL:\n%s", mailer.Messages[0].Body)
	}
}

// TestRequestResetAdmissionDeniedBeforeUserLookup 守护找回链路起点：
// 跨区/不可用的租户必须 503 原样上抛，且不得查用户、不得写令牌、不得发信；
// 账号不存在的静默语义由 TestRequestResetNoEnumeration 单独守护。
func TestRequestResetAdmissionDeniedBeforeUserLookup(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	adm := tenantadmission.NewStubAdmission()
	adm.SetErr(tenantadmission.UnavailableDenial())
	mailer := &mail.NoopMailer{}
	store := &saveCountingStore{Store: NewMemoryStore()}
	revocation := platformcred.New(platformcred.NewMemorySink(), platformcred.NewMemoryReporter(), time.Hour)
	svc := NewService(Deps{
		Users: users, Writer: users, Store: store, Throttle: allowThrottle{},
		Captchas: allowCaptcha{}, Mailer: mailer, Admission: adm, Revocation: revocation,
		PagesURL: "http://localhost:5173", 		Auditor: notify.NewAuditor(&notify.NoopQueue{}), Renderer: mail.NewTemplateRenderer(),
		Brands: tenantbranding.StaticReader{Config: tenantbranding.Default("t1")},
	})

	ctx := domain.WithTenant(context.Background(), "t1")
	err := svc.RequestReset(ctx, resetReq("alice@example.com"))
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeStateUnavailable {
		t.Fatalf("admission denial must surface unchanged as 503, got %v", err)
	}
	if adm.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", adm.CallCount())
	}
	if store.saves != 0 || mailer.Count() != 0 {
		t.Fatalf("denied tenant must not issue token or send mail: saves=%d mails=%d", store.saves, mailer.Count())
	}
}

func TestResetConsumesTokenChangesPasswordAndRevokes(t *testing.T) {
	users := newTestUsers()
	u := activeUser("u1", "alice@example.com", "Old!Pass123")
	users.add(u)
	svc, _, _, sink := newTestService(users)
	ctx := domain.WithTenant(context.Background(), "t1")

	if err := svc.RequestReset(ctx, resetReq("alice@example.com")); err != nil {
		t.Fatal(err)
	}
	token := extractToken(t, svc, ctx)
	if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if !passwordhash.Default().Verify(u.PasswordHash, "New!Pass456") {
		t.Fatal("password hash not updated")
	}
	if got := sink.Steps(); len(got) < 2 || got[0] != platformcred.StepBumpCredentialVersion || got[1] != platformcred.StepRevokeUser {
		t.Fatalf("account revoke must bump generation then mark user, steps = %v", got)
	}
	if err := svc.Reset(ctx, token, "Another!789"); err == nil {
		t.Fatal("token should be single-use")
	}
}

// TestResetRevokeFailureLeavesPasswordUntouched 是 revoke-before-write 的端到端注入断言。
func TestResetRevokeFailureLeavesPasswordUntouched(t *testing.T) {
	users := newTestUsers()
	u := activeUser("u1", "alice@example.com", "Old!Pass123")
	users.add(u)
	svc, _, _, sink := newTestService(users)
	ctx := domain.WithTenant(context.Background(), "t1")

	sink.SetFail(platformcred.StepRevokeUser, errors.New("redis down"))
	token := extractToken(t, svc, ctx)
	err := svc.Reset(ctx, token, "New!Pass456")
	api, ok := err.(*response.APIError)
	if !ok || api.HTTPStatus != 503 || api.Code != response.CodeStateUnavailable {
		t.Fatalf("critical revocation failure must be 503, got %v", err)
	}
	if !passwordhash.Default().Verify(u.PasswordHash, "Old!Pass123") {
		t.Fatal("password was changed despite revocation failure")
	}
	if got := sink.Steps(); !reflectStepsEqual(got, []string{platformcred.StepBumpCredentialVersion, platformcred.StepRevokeUser}) {
		t.Fatalf("must stop after critical failure, steps = %v", got)
	}
}

func reflectStepsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestResetRejectsWeakPassword(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, _, _, _ := newTestService(users)
	ctx := domain.WithTenant(context.Background(), "t1")
	token := extractToken(t, svc, ctx)
	if err := svc.Reset(ctx, token, "123"); err == nil {
		t.Fatal("weak password should be rejected")
	}
}

func TestResetInvalidToken(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, _, _, _ := newTestService(users)
	ctx := domain.WithTenant(context.Background(), "t1")
	if err := svc.Reset(ctx, "does-not-exist", "New!Pass456"); err == nil {
		t.Fatal("invalid token should be rejected")
	}
}

func extractToken(t *testing.T, svc *Service, ctx context.Context) string {
	t.Helper()
	mailer := svc.mailer.(*mail.NoopMailer)
	before := mailer.Count()
	if err := svc.RequestReset(ctx, resetReq("alice@example.com")); err != nil {
		t.Fatal(err)
	}
	msg := mailer.Messages[before]
	const marker = "token="
	idx := strings.Index(msg.Body, marker)
	if idx < 0 {
		t.Fatal("no token in email body")
	}
	rest := msg.Body[idx+len(marker):]
	if end := strings.IndexAny(rest, "\"&< "); end >= 0 {
		rest = rest[:end]
	}
	return rest
}

func TestResetDeniedByAdmissionHasNoSideEffects(t *testing.T) {
	users := newTestUsers()
	u := activeUser("u1", "alice@example.com", "Old!Pass123")
	users.add(u)
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.RegionDenial())
	svc, _, _, sink := newTestServiceWithAdmission(users, stub)

	ctx := domain.WithTenant(context.Background(), "t1")
	// RequestReset 现在也先做租户准入，跨区租户无法领取令牌；这里直接传占位令牌，
	// 断言 Reset 仍在触碰 store 之前被拒绝。
	token := "token-never-issued"
	err := svc.Reset(ctx, token, "New!Pass456")
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeForbidden {
		t.Fatalf("expected FORBIDDEN, got %v", err)
	}
	if !passwordhash.Default().Verify(u.PasswordHash, "Old!Pass123") {
		t.Fatal("password was changed despite region denial")
	}
	if len(sink.Steps()) != 0 {
		t.Fatalf("denied reset had side effects: %v", sink.Steps())
	}
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", stub.CallCount())
	}
}

func TestResetUsesAdmittedPasswordPolicy(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	cfg := domain.DefaultTenantConfig()
	cfg.Password.MinLength = 16
	stub := tenantadmission.NewStubAdmission()
	stub.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 3))
	svc, _, _, _ := newTestServiceWithAdmission(users, stub)

	ctx := domain.WithTenant(context.Background(), "t1")
	token := extractToken(t, svc, ctx)
	if err := svc.Reset(ctx, token, "New!Pass456"); err == nil {
		t.Fatal("password shorter than admitted policy must be rejected")
	}
	token2 := extractToken(t, svc, ctx)
	if err := svc.Reset(ctx, token2, "VeryLongStr0ng!Pass456"); err != nil {
		t.Fatalf("admitted policy should accept long password: %v", err)
	}
	// 每次 extractToken（RequestReset）+ 每次 Reset 各一次 Admit：2 次发信 + 2 次重置。
	if stub.CallCount() != 4 {
		t.Fatalf("admission calls = %d, want 4", stub.CallCount())
	}
}

// TestUnverifiedEmailCannotRecover 守护恢复资格判据：未验证邮箱不发放重置令牌，
// 且响应与发信行为和不存在的账号完全一致（防枚举）。
func TestUnverifiedEmailCannotRecover(t *testing.T) {
	users := newTestUsers()
	u := activeUser("u1", "alice@example.com", "Old!Pass123")
	u.EmailVerifiedAt = nil
	users.add(u)
	svc, mailer, _, _ := newTestService(users)
	ctx := domain.WithTenant(context.Background(), "t1")

	if err := svc.RequestReset(ctx, resetReq("alice@example.com")); err != nil {
		t.Fatalf("unverified account must not error: %v", err)
	}
	if mailer.Count() != 0 {
		t.Fatalf("unverified email must not receive reset link, got %d", mailer.Count())
	}
}

// TestVerificationLifecycle 验证邮箱验证令牌可消费、标记已验证、且单次使用。
func TestVerificationLifecycle(t *testing.T) {
	users := newTestUsers()
	u := activeUser("u1", "alice@example.com", "Old!Pass123")
	u.EmailVerifiedAt = nil
	users.add(u)
	svc, mailer, _, _ := newTestService(users)
	ctx := domain.WithTenant(context.Background(), "t1")

	if err := svc.RequestVerification(ctx, "t1", "u1", "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if mailer.Count() != 1 {
		t.Fatalf("expected 1 verification email, got %d", mailer.Count())
	}
	body := mailer.Messages[0].Body
	const marker = "token="
	idx := strings.Index(body, marker)
	if idx < 0 {
		t.Fatal("verification email missing token")
	}
	token := body[idx+len(marker):]
	if end := strings.IndexAny(token, "\"&< "); end >= 0 {
		token = token[:end]
	}
	if err := svc.VerifyEmail(ctx, token); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}
	if users.byID["u1"].EmailVerifiedAt == nil {
		t.Fatal("email must be marked verified")
	}
	if err := svc.VerifyEmail(ctx, token); err == nil {
		t.Fatal("verification token must be single-use")
	}
}
