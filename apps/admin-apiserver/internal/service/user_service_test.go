package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type capturingPublisher struct {
	actions []string
	users   []string
}

func (p *capturingPublisher) PublishUserChanged(ctx context.Context, tenantID, userID, action string) error {
	p.actions = append(p.actions, action)
	p.users = append(p.users, userID)
	return nil
}

type capturingLockoutClearer struct {
	calls []string
	err   error
}

func (c *capturingLockoutClearer) Clear(_ context.Context, tenantID, userID string) error {
	c.calls = append(c.calls, tenantID+":"+userID)
	return c.err
}

type userServiceOption func(*service.UserServiceDeps)

func withPublisher(p service.EventPublisher) userServiceOption {
	return func(deps *service.UserServiceDeps) { deps.Publisher = p }
}
func withClearer(c service.LockoutClearer) userServiceOption {
	return func(deps *service.UserServiceDeps) { deps.LockoutClearer = c }
}
func withRevocation(r platformcred.SubjectRevocation) userServiceOption {
	return func(deps *service.UserServiceDeps) { deps.Revocation = r }
}
func withVerification(v service.EmailVerificationRequester) userServiceOption {
	return func(deps *service.UserServiceDeps) { deps.Verification = v }
}
func withReporter(r service.EventReporter) userServiceOption {
	return func(deps *service.UserServiceDeps) { deps.Reporter = r }
}

// txMarkKey 标记「回调运行在事务内」：依赖写必须看到它，否则就是两次提交。
type txMarkKey struct{}

type recordingTransaction struct {
	commits   int
	rollbacks int
}

func (r *recordingTransaction) Within(ctx context.Context, fn func(context.Context) error) error {
	// 生产适配器是 db.Store.Within；这里只标记 ctx 并记录提交/回滚次数。
	if err := fn(context.WithValue(ctx, txMarkKey{}, true)); err != nil {
		r.rollbacks++
		return err
	}
	r.commits++
	return nil
}

func withTransaction(tx service.TransactionRunner) userServiceOption {
	return func(deps *service.UserServiceDeps) { deps.Transaction = tx }
}

func newUserService(opts ...userServiceOption) (*service.UserService, *repository.MemoryUserRepository, *repository.MemoryOrgRepository) {
	ur := repository.NewMemoryUserRepository()
	or := repository.NewMemoryOrgRepository()
	deps := testsupport.UserServiceDeps(ur, or, defaultTenantConfigs{})
	deps.LockoutClearer = &capturingLockoutClearer{}
	for _, opt := range opts {
		opt(&deps)
	}
	return service.NewUserService(deps), ur, or
}

func userCtx() context.Context { return domain.WithTenant(context.Background(), "t_1") }

func TestUserCreateSuccess(t *testing.T) {
	svc, _, _ := newUserService()
	u, err := svc.Create(userCtx(), service.UserCreateInput{
		Phone: "13800000001", Email: "A@Example.com", Password: "Str0ng!Pass", DisplayName: " 张三 ",
	})
	if err != nil {
		t.Fatal(err)
	}
	if u.Email != "a@example.com" || u.DisplayName != "张三" || u.Username != "13800000001" {
		t.Fatalf("normalized fields wrong: %+v", u)
	}
	if service.VerifyPassword("Str0ng!Pass", u.PasswordHash) == false {
		t.Fatal("password not hashed correctly")
	}
	if u.Status != "active" {
		t.Fatalf("status = %q", u.Status)
	}
}

func TestUserCreateRequiresIdentifier(t *testing.T) {
	svc, _, _ := newUserService()
	_, err := svc.Create(userCtx(), service.UserCreateInput{Password: "Str0ng!Pass"})
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeValidation {
		t.Fatalf("expected VALIDATION_ERROR, got %v", err)
	}
}

func TestUserCreateRejectsBadFormats(t *testing.T) {
	svc, _, _ := newUserService()
	cases := []service.UserCreateInput{
		{Phone: "abc", Password: "Str0ng!Pass"},
		{Email: "not-an-email", Password: "Str0ng!Pass"},
	}
	for _, in := range cases {
		_, err := svc.Create(userCtx(), in)
		if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeValidation {
			t.Errorf("expected validation error for %+v, got %v", in, err)
		}
	}
}

func TestUserCreateRejectsWeakPassword(t *testing.T) {
	svc, _, _ := newUserService()
	_, err := svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000001", Password: "123456"})
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeValidation {
		t.Fatalf("expected validation error, got %v", err)
	}
}

func TestUserCreateDuplicateIdentifiers(t *testing.T) {
	svc, _, _ := newUserService()
	svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000001", Email: "a@x.com", Password: "Str0ng!Pass"})
	_, err := svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000001", Password: "Str0ng!Pass"})
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeConflict {
		t.Fatalf("expected CONFLICT, got %v", err)
	}
}

func TestUserCreateWithOrgAssignment(t *testing.T) {
	svc, users, or := newUserService()
	// 先建组织
	orgSvc := service.NewOrgService(or, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
	org, _ := orgSvc.Create(userCtx(), service.OrgCreateInput{Name: "研发", Code: "rd"})

	u, err := svc.Create(userCtx(), service.UserCreateInput{
		Phone: "13800000001", Password: "Str0ng!Pass", OrgIDs: []string{org.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	bindings, _ := service.NewMemberService(testsupport.NewMemberStore(users), testsupport.TenantWideScope{}, testsupport.NoopLockouts{}).GetUserOrgs(userCtx(), u.ID)
	if len(bindings) != 1 || !bindings[0].IsPrimary {
		t.Fatalf("bindings = %+v", bindings)
	}
}

func TestUserCreateRejectsMissingOrg(t *testing.T) {
	svc, _, _ := newUserService()
	_, err := svc.Create(userCtx(), service.UserCreateInput{
		Phone: "13800000001", Password: "Str0ng!Pass", OrgIDs: []string{"missing"},
	})
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeNotFound {
		t.Fatalf("expected NOT_FOUND, got %v", err)
	}
}

type failingExtRepo struct {
	*repository.MemorySCIMUserExtRepository
	saveErr  error
	insideTx bool
}

func (r *failingExtRepo) Save(ctx context.Context, ext *domain.SCIMUserExt) error {
	_, r.insideTx = ctx.Value(txMarkKey{}).(bool)
	if r.saveErr != nil {
		return r.saveErr
	}
	return r.MemorySCIMUserExtRepository.Save(ctx, ext)
}

// TestSCIMCreateUserRunsExtWriteInsideTransaction 守护 ADMIN-19：
// SCIM 建号与 ext 行必须共享一次提交，依赖写看到的 ctx 必须带事务标记。
func TestSCIMCreateUserRunsExtWriteInsideTransaction(t *testing.T) {
	tx := &recordingTransaction{}
	svc, repo, _ := newUserService(withTransaction(tx))
	exts := &failingExtRepo{MemorySCIMUserExtRepository: repository.NewMemorySCIMUserExtRepository()}
	prov := svc.SCIMProvisioner(repository.NewMemorySCIMGroupRepository(), exts)

	created, err := prov.CreateUser(userCtx(), service.UserCreateInput{
		Phone: "13800000001", Email: "a@x.com", Password: "Str0ng!Pass",
	}, strPtr("ext-1"))
	if err != nil {
		t.Fatal(err)
	}
	if !exts.insideTx {
		t.Fatal("dependent ext write ran outside the account transaction")
	}
	if tx.commits != 1 || tx.rollbacks != 0 {
		t.Fatalf("transaction = %+v, want one commit", tx)
	}
	if stored, err := repo.GetByID(userCtx(), created.User.ID); err != nil || stored.ID == "" {
		t.Fatalf("account not committed: %v", err)
	}
}

// TestSCIMCreateUserFailsWholeCreateOnExtWriteError 守护 ADMIN-19：
// 依赖写失败必须让整次建号失败，而不是留下「账号在、供给属性缺」的半成品。
func TestSCIMCreateUserFailsWholeCreateOnExtWriteError(t *testing.T) {
	boom := errors.New("scim ext write failed")
	tx := &recordingTransaction{}
	svc, _, _ := newUserService(withTransaction(tx))
	exts := &failingExtRepo{MemorySCIMUserExtRepository: repository.NewMemorySCIMUserExtRepository(), saveErr: boom}
	prov := svc.SCIMProvisioner(repository.NewMemorySCIMGroupRepository(), exts)

	_, err := prov.CreateUser(userCtx(), service.UserCreateInput{
		Phone: "13800000002", Password: "Str0ng!Pass",
	}, nil)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want dependent-write error", err)
	}
	if tx.rollbacks != 1 || tx.commits != 0 {
		t.Fatalf("transaction = %+v, want one rollback", tx)
	}
}

// TestSCIMDeleteUserRejectsStaleVersion 守护 ADMIN-19：
// If-Match 的版本判定必须与删除同事务，过期版本不能删除成功。
func TestSCIMDeleteUserRejectsStaleVersion(t *testing.T) {
	svc, repo, _ := newUserService()
	prov := svc.SCIMProvisioner(repository.NewMemorySCIMGroupRepository(), repository.NewMemorySCIMUserExtRepository())
	u, err := svc.Create(userCtx(), service.UserCreateInput{
		Phone: "13800000003", Password: "Str0ng!Pass",
	})
	if err != nil {
		t.Fatal(err)
	}
	stale := u.Version

	// 一次管理面更新把版本推进到 stale+1。
	if _, err := svc.Update(userCtx(), u.ID, service.UserUpdateInput{DisplayName: strPtr("新名字")}); err != nil {
		t.Fatal(err)
	}

	err = prov.DeleteUser(userCtx(), u.ID, stale)
	apiErr, ok := err.(*response.APIError)
	if !ok || apiErr.Code != response.CodeConflict {
		t.Fatalf("stale delete err = %v, want conflict", err)
	}
	if !errors.Is(err, repository.ErrVersionConflict) {
		t.Fatalf("conflict must keep the version sentinel: %v", err)
	}
	if _, err := repo.GetByID(userCtx(), u.ID); err != nil {
		t.Fatalf("stale delete must not remove the account: %v", err)
	}

	// 读到最新版本后条件删除才能成功。
	current, err := svc.Get(userCtx(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := prov.DeleteUser(userCtx(), u.ID, current.Version); err != nil {
		t.Fatalf("current-version delete failed: %v", err)
	}
}

func TestUserSetStatusAndUnlock(t *testing.T) {
	pub := &capturingPublisher{}
	svc, _, _ := newUserService(withPublisher(pub))
	u, _ := svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000001", Password: "Str0ng!Pass"})

	got, err := svc.SetStatus(userCtx(), u.ID, "suspended")
	if err != nil || got.Status != "suspended" {
		t.Fatalf("suspend failed: %+v %v", got, err)
	}
	if len(pub.actions) != 1 || pub.actions[0] != "suspended" {
		t.Fatalf("event not published: %+v", pub)
	}

	got, err = svc.SetStatus(userCtx(), u.ID, "active")
	if err != nil || got.Status != "active" {
		t.Fatalf("activate failed: %+v %v", got, err)
	}
	if len(pub.actions) != 1 {
		t.Fatal("activate should not publish event")
	}

	if _, err := svc.SetStatus(userCtx(), u.ID, "bogus"); err == nil {
		t.Fatal("invalid status should fail")
	}
}

func TestUserUnlock(t *testing.T) {
	clearer := &capturingLockoutClearer{}
	svc, ur, _ := newUserService(withClearer(clearer))
	u, _ := svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000001", Password: "Str0ng!Pass"})
	stored, _ := ur.GetByID(userCtx(), u.ID)
	stored.FailedCount = 5
	locked := time.Now().Add(15 * time.Minute)
	stored.LockedUntil = &locked
	ur.Update(userCtx(), stored)

	got, err := svc.Unlock(userCtx(), u.ID)
	if err != nil || got.FailedCount != 0 || got.LockedUntil != nil {
		t.Fatalf("unlock failed: %+v %v", got, err)
	}
	// 真实计数在 auth-service Redis，不清这里就是假解锁。
	if len(clearer.calls) != 1 || clearer.calls[0] != "t_1:"+u.ID {
		t.Fatalf("lockout clear calls = %v, want [t_1:%s]", clearer.calls, u.ID)
	}
}

func TestUserUnlockFailsClosedWhenLockoutClearFails(t *testing.T) {
	clearer := &capturingLockoutClearer{err: errors.New("redis down")}
	svc, ur, _ := newUserService(withClearer(clearer))
	u, _ := svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000001", Password: "Str0ng!Pass"})
	stored, _ := ur.GetByID(userCtx(), u.ID)
	stored.FailedCount = 5
	_ = ur.Update(userCtx(), stored)

	_, err := svc.Unlock(userCtx(), u.ID)
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != 503 {
		t.Fatalf("unlock must fail closed with 503 when Redis clear fails: %v", err)
	}
	if strings.Contains(err.Error(), "redis down") {
		t.Fatalf("503 details must not leak backend error: %v", err)
	}
}

func TestUserChangePassword(t *testing.T) {
	pub := &capturingPublisher{}
	svc, _, _ := newUserService(withPublisher(pub))
	u, _ := svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000001", Password: "Str0ng!Pass"})

	if err := svc.ChangePassword(userCtx(), u.ID, "wrong", "NewStr0ng!Pass"); err == nil {
		t.Fatal("wrong old password should fail")
	}
	if err := svc.ChangePassword(userCtx(), u.ID, "Str0ng!Pass", "123456"); err == nil {
		t.Fatal("weak new password should fail")
	}
	if err := svc.ChangePassword(userCtx(), u.ID, "Str0ng!Pass", "NewStr0ng!Pass"); err != nil {
		t.Fatal(err)
	}
	if len(pub.actions) != 1 || pub.actions[0] != "password_changed" {
		t.Fatalf("event = %+v", pub)
	}
}

func TestUserBindPhoneAndEmail(t *testing.T) {
	svc, _, _ := newUserService()
	u1, _ := svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000001", Email: "a@x.com", Password: "Str0ng!Pass"})
	svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000002", Email: "b@x.com", Password: "Str0ng!Pass"})

	if _, err := svc.BindPhone(userCtx(), u1.ID, "13800000002"); err == nil {
		t.Fatal("duplicate phone should fail")
	}
	if _, err := svc.BindEmail(userCtx(), u1.ID, "b@x.com"); err == nil {
		t.Fatal("duplicate email should fail")
	}
	got, err := svc.BindPhone(userCtx(), u1.ID, "13900000009")
	if err != nil || got.Phone != "13900000009" {
		t.Fatalf("bind phone failed: %+v %v", got, err)
	}
	got, err = svc.BindEmail(userCtx(), u1.ID, "new@x.com")
	if err != nil || got.Email != "new@x.com" {
		t.Fatalf("bind email failed: %+v %v", got, err)
	}
}

func TestUserBindEmailClearsVerifiedState(t *testing.T) {
	svc, ur, _ := newUserService()
	u, _ := svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000001", Email: "a@x.com", Password: "Str0ng!Pass"})
	now := time.Now()
	u.EmailVerifiedAt = &now
	if err := ur.Update(userCtx(), u); err != nil {
		t.Fatal(err)
	}

	got, err := svc.BindEmail(userCtx(), u.ID, "new@x.com")
	if err != nil {
		t.Fatal(err)
	}
	if got.EmailVerifiedAt != nil {
		t.Fatal("new email must not inherit verified state; it can otherwise take over password recovery")
	}
	stored, _ := ur.GetByID(userCtx(), u.ID)
	if stored.EmailVerifiedAt != nil {
		t.Fatal("cleared verified state must be persisted")
	}
}

func TestUserBindPhoneClearsVerifiedState(t *testing.T) {
	svc, ur, _ := newUserService()
	u, _ := svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000001", Email: "a@x.com", Password: "Str0ng!Pass"})
	now := time.Now()
	u.PhoneVerifiedAt = &now
	if err := ur.Update(userCtx(), u); err != nil {
		t.Fatal(err)
	}

	got, err := svc.BindPhone(userCtx(), u.ID, "13900000009")
	if err != nil {
		t.Fatal(err)
	}
	if got.PhoneVerifiedAt != nil {
		t.Fatal("new phone must not inherit verified state")
	}
	stored, _ := ur.GetByID(userCtx(), u.ID)
	if stored.PhoneVerifiedAt != nil {
		t.Fatal("cleared phone verification must be persisted")
	}
}

func TestSCIMClearIdentifiersClearsVerifiedState(t *testing.T) {
	svc, ur, _ := newUserService()
	prov := svc.SCIMProvisioner(repository.NewMemorySCIMGroupRepository(), repository.NewMemorySCIMUserExtRepository())
	u, _ := svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000001", Email: "a@x.com", Password: "Str0ng!Pass"})
	now := time.Now()
	u.EmailVerifiedAt = &now
	u.PhoneVerifiedAt = &now
	if err := ur.Update(userCtx(), u); err != nil {
		t.Fatal(err)
	}

	empty := ""
	if _, err := prov.ReplaceUser(userCtx(), u.ID, service.UserReplaceInput{Email: &empty, Phone: &empty}); err != nil {
		t.Fatal(err)
	}
	stored, _ := ur.GetByID(userCtx(), u.ID)
	if stored.Email != "" || stored.Phone != "" {
		t.Fatalf("identifiers not cleared: %+v", stored)
	}
	if stored.EmailVerifiedAt != nil || stored.PhoneVerifiedAt != nil {
		t.Fatal("cleared identifiers must not keep verification timestamps")
	}

	// 标识已经清空时再次清除仍是幂等 no-op。
	if _, err := prov.ReplaceUser(userCtx(), u.ID, service.UserReplaceInput{Email: &empty, Phone: &empty}); err != nil {
		t.Fatal(err)
	}
}

func TestUserDelete(t *testing.T) {
	pub := &capturingPublisher{}
	svc, ur, _ := newUserService(withPublisher(pub))
	u, _ := svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000001", Password: "Str0ng!Pass"})

	if err := svc.Delete(userCtx(), u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ur.GetByID(userCtx(), u.ID); err != repository.ErrNotFound {
		t.Fatal("deleted user should not be found")
	}
	if len(pub.actions) != 1 || pub.actions[0] != "deleted" {
		t.Fatalf("event = %+v", pub)
	}
}

func TestUserChangesRevokeTokens(t *testing.T) {
	sink := platformcred.NewMemorySink()
	svc, _, _ := newUserService(withRevocation(platformcred.New(sink, platformcred.NewMemoryReporter(), time.Hour)))
	u, err := svc.Create(userCtx(), service.UserCreateInput{
		Phone: "13800000009", Password: "Str0ng!Pass",
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := svc.SetStatus(userCtx(), u.ID, "suspended"); err != nil {
		t.Fatal(err)
	}
	if err := svc.ResetPassword(userCtx(), u.ID, "N3w!Str0ngPass"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Unlock(userCtx(), u.ID); err != nil {
		t.Fatal(err)
	}
	steps := sink.Steps()
	critical := 0
	for _, step := range steps {
		if step == platformcred.StepRevokeUser {
			critical++
		}
	}
	if critical != 2 {
		t.Fatalf("both actions must revoke at user level via C3, steps = %v", steps)
	}
}

func TestAdminCriticalRevokeFailureLeavesStateUntouched(t *testing.T) {
	sink := platformcred.NewMemorySink()
	sink.SetFail(platformcred.StepRevokeUser, errors.New("grpc unavailable"))
	svc, ur, _ := newUserService(withRevocation(platformcred.New(sink, platformcred.NewMemoryReporter(), time.Hour)))
	u, err := svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000008", Password: "Str0ng!Pass"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := svc.SetStatus(userCtx(), u.ID, "suspended"); err == nil {
		t.Fatal("suspend must fail when revocation is unavailable")
	}
	got, err := ur.GetByID(userCtx(), u.ID)
	if err != nil || got.Status != "active" {
		t.Fatalf("status changed despite revocation failure: %+v %v", got, err)
	}
	if err := svc.ResetPassword(userCtx(), u.ID, "N3w!Str0ngPass"); err == nil {
		t.Fatal("password reset must fail when revocation is unavailable")
	}
	got, err = ur.GetByID(userCtx(), u.ID)
	if err != nil || !service.VerifyPassword("Str0ng!Pass", got.PasswordHash) {
		t.Fatalf("password changed despite revocation failure: %+v %v", got, err)
	}
	if err := svc.Delete(userCtx(), u.ID); err == nil {
		t.Fatal("delete must fail when revocation is unavailable")
	}
	if _, err := ur.GetByID(userCtx(), u.ID); err != nil {
		t.Fatalf("user deleted despite revocation failure: %v", err)
	}
}

func TestUserListPagination(t *testing.T) {
	svc, _, _ := newUserService()
	for i := 0; i < 3; i++ {
		svc.Create(userCtx(), service.UserCreateInput{
			Phone: "1380000000" + string(rune('1'+i)), Password: "Str0ng!Pass",
		})
	}
	list, err := svc.List(userCtx(), 0, 2)
	if err != nil || len(list) != 2 {
		t.Fatalf("list = %d, err = %v", len(list), err)
	}
	if _, err := svc.List(userCtx(), 0, 201); err == nil {
		t.Fatal("limit > 200 should fail")
	}
}

func TestUserServiceRequiresAssignmentScopeAtConstruction(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("missing assignment scope must be a composition error")
		}
	}()
	repo := repository.NewMemoryUserRepository()
	deps := testsupport.UserServiceDeps(repo, repository.NewMemoryOrgRepository(), defaultTenantConfigs{})
	deps.AssignmentScope = nil
	_ = service.NewUserService(deps)
}

type defaultTenantConfigs struct{}

func (defaultTenantConfigs) GetConfig(context.Context, string) (*domain.TenantConfig, error) {
	cfg := domain.DefaultTenantConfig()
	return &cfg, nil
}
