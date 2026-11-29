package passwordreset

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"golang.org/x/crypto/bcrypt"
)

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
func (s *testUsers) GetByID(_ context.Context, id string) (*domain.User, error) {
	if u, ok := s.byID[id]; ok {
		return u, nil
	}
	return nil, errors.New("not found")
}
func (s *testUsers) GetByEmail(_ context.Context, v string) (*domain.User, error) {
	if u, ok := s.byMail[v]; ok {
		return u, nil
	}
	return nil, errors.New("not found")
}
func (s *testUsers) GetByPhone(_ context.Context, v string) (*domain.User, error) {
	if u, ok := s.byPhone[v]; ok {
		return u, nil
	}
	return nil, errors.New("not found")
}
func (s *testUsers) GetByUsername(_ context.Context, v string) (*domain.User, error) {
	if u, ok := s.byName[v]; ok {
		return u, nil
	}
	return nil, errors.New("not found")
}
func (s *testUsers) UpdatePasswordHash(_ context.Context, _ string, userID, hash string) error {
	u, ok := s.byID[userID]
	if !ok {
		return errors.New("not found")
	}
	u.PasswordHash = hash
	return nil
}

type testConfig struct{ cfg domain.TenantConfig }

func (c *testConfig) GetConfig(context.Context, string) (domain.TenantConfig, error) {
	return c.cfg, nil
}

type testRevoker struct{ called []string }

func (r *testRevoker) RevokeUser(_ context.Context, _, userID string, _ time.Duration) error {
	r.called = append(r.called, "revoke:"+userID)
	return nil
}

type testSessions struct{ called []string }

func (s *testSessions) DeleteUserSessions(_ context.Context, _, userID string) error {
	s.called = append(s.called, "sessions:"+userID)
	return nil
}

func activeUser(id, email string, password string) *domain.User {
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), 12)
	return &domain.User{ID: id, Email: email, Username: strings.Split(email, "@")[0], PasswordHash: string(hash), Status: "active"}
}

func newTestService(users *testUsers) (*Service, *mail.NoopMailer, *MemoryStore, *testRevoker, *testSessions) {
	mailer := &mail.NoopMailer{}
	store := NewMemoryStore()
	revoker := &testRevoker{}
	sessions := &testSessions{}
	cfg := &testConfig{cfg: domain.DefaultTenantConfig()}
	svc := NewService(users, users, store, mailer, cfg, revoker, sessions, "http://localhost:5173")
	return svc, mailer, store, revoker, sessions
}

func TestRequestResetSendsEmailAndStoresHash(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, mailer, _, _, _ := newTestService(users)

	ctx := domain.WithTenant(context.Background(), "t1")
	if err := svc.RequestReset(ctx, "alice@example.com"); err != nil {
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
	svc, mailer, _, _, _ := newTestService(users)
	ctx := domain.WithTenant(context.Background(), "t1")

	// 不存在的账号：不报错、不发信。
	if err := svc.RequestReset(ctx, "nobody@example.com"); err != nil {
		t.Fatalf("unknown account should not error: %v", err)
	}
	if mailer.Count() != 0 {
		t.Fatalf("unknown account must not send email, got %d", mailer.Count())
	}
}

func TestResetConsumesTokenChangesPasswordAndRevokes(t *testing.T) {
	users := newTestUsers()
	u := activeUser("u1", "alice@example.com", "Old!Pass123")
	users.add(u)
	svc, _, store, revoker, sessions := newTestService(users)
	ctx := domain.WithTenant(context.Background(), "t1")

	if err := svc.RequestReset(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	// 从发信内容中取出明文 token。
	token := extractToken(t, svc, ctx)

	if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte("New!Pass456")); err != nil {
		t.Fatal("password hash not updated")
	}
	if len(revoker.called) != 1 || len(sessions.called) != 1 {
		t.Fatalf("expected revoke + session deletion, got %v %v", revoker.called, sessions.called)
	}
	// 令牌一次性：第二次使用必须失败，且不能再次改密。
	if err := svc.Reset(ctx, token, "Another!789"); err == nil {
		t.Fatal("token should be single-use")
	}
	_ = store
}

func TestResetRejectsWeakPassword(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, _, _, _, _ := newTestService(users)
	ctx := domain.WithTenant(context.Background(), "t1")
	token := extractToken(t, svc, ctx)

	if err := svc.Reset(ctx, token, "123"); err == nil {
		t.Fatal("weak password should be rejected")
	}
}

func TestResetInvalidToken(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, _, _, _, _ := newTestService(users)
	ctx := domain.WithTenant(context.Background(), "t1")
	if err := svc.Reset(ctx, "does-not-exist", "New!Pass456"); err == nil {
		t.Fatal("invalid token should be rejected")
	}
}

// extractToken 通过重新发信取一份可用的明文 token。
func extractToken(t *testing.T, svc *Service, ctx context.Context) string {
	t.Helper()
	mailer := svc.mailer.(*mail.NoopMailer)
	before := mailer.Count()
	if err := svc.RequestReset(ctx, "alice@example.com"); err != nil {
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

// TestResetDeniedByAdmissionHasNoSideEffects 证明跨区拒绝不改密、不撤销 token/session。
func TestResetDeniedByAdmissionHasNoSideEffects(t *testing.T) {
	users := newTestUsers()
	u := activeUser("u1", "alice@example.com", "Old!Pass123")
	users.add(u)
	svc, _, _, revoker, sessions := newTestService(users)
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.RegionDenial())
	svc.SetAdmission(stub)

	ctx := domain.WithTenant(context.Background(), "t1")
	token := extractToken(t, svc, ctx)
	err := svc.Reset(ctx, token, "New!Pass456")
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeForbidden {
		t.Fatalf("expected FORBIDDEN, got %v", err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte("Old!Pass123")); err != nil {
		t.Fatal("password was changed despite region denial")
	}
	if len(revoker.called) != 0 || len(sessions.called) != 0 {
		t.Fatalf("denied reset had side effects: %v %v", revoker.called, sessions.called)
	}
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", stub.CallCount())
	}
}

// TestResetUsesAdmittedPasswordPolicy 成功路径必须使用已准入配置的密码策略。
func TestResetUsesAdmittedPasswordPolicy(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, _, _, _, _ := newTestService(users)
	cfg := domain.DefaultTenantConfig()
	cfg.Password.MinLength = 16
	stub := tenantadmission.NewStubAdmission()
	stub.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 3))
	svc.SetAdmission(stub)

	ctx := domain.WithTenant(context.Background(), "t1")
	token := extractToken(t, svc, ctx)
	if err := svc.Reset(ctx, token, "New!Pass456"); err == nil {
		t.Fatal("password shorter than admitted policy must be rejected")
	}
	// 令牌未被消费（策略校验在写库前），可再次使用。
	token2 := extractToken(t, svc, ctx)
	if err := svc.Reset(ctx, token2, "VeryLongStr0ng!Pass456"); err != nil {
		t.Fatalf("admitted policy should accept long password: %v", err)
	}
	if stub.CallCount() != 2 {
		t.Fatalf("admission calls = %d, want 2", stub.CallCount())
	}
}

var _ = time.Now
