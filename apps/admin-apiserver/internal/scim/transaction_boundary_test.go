package scim_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/scim"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
)

// scimTxMarkKey 标记「回调运行在事务内」：SCIM 依赖写必须看到它，
// 否则账号与供给属性就是两次提交（ADMIN-19）。
type scimTxMarkKey struct{}

type markingTransaction struct{ commits int }

func (m *markingTransaction) Within(ctx context.Context, fn func(context.Context) error) error {
	if err := fn(context.WithValue(ctx, scimTxMarkKey{}, true)); err != nil {
		return err
	}
	m.commits++
	return nil
}

// probingExtRepo 记录 ext 写入是否发生在事务内。
type probingExtRepo struct {
	*repository.MemorySCIMUserExtRepository
	saves     int
	savesInTx int
}

func (p *probingExtRepo) Save(ctx context.Context, ext *domain.SCIMUserExt) error {
	p.saves++
	if _, ok := ctx.Value(scimTxMarkKey{}).(bool); ok {
		p.savesInTx++
	}
	return p.MemorySCIMUserExtRepository.Save(ctx, ext)
}

// versionRecordingUserRepo 记录条件删除收到的期望版本。
type versionRecordingUserRepo struct {
	*repository.MemoryUserRepository
	deleteVersions []int64
	// conflict 模拟「读到的版本在删除事务前被并发写入推进」。
	conflict bool
}

func (r *versionRecordingUserRepo) Delete(ctx context.Context, id string) error {
	// 无条件删除路径：记录 0，与条件删除共用一个序列便于断言顺序。
	r.deleteVersions = append(r.deleteVersions, 0)
	return r.MemoryUserRepository.Delete(ctx, id)
}

func (r *versionRecordingUserRepo) DeleteVersion(ctx context.Context, id string, expected int64) error {
	r.deleteVersions = append(r.deleteVersions, expected)
	if r.conflict {
		return repository.ErrVersionConflict
	}
	return r.MemoryUserRepository.DeleteVersion(ctx, id, expected)
}

// versionRecordingGroupRepo 记录条件删除收到的期望版本。
type versionRecordingGroupRepo struct {
	*repository.MemorySCIMGroupRepository
	deleteVersions []int64
}

func (r *versionRecordingGroupRepo) DeleteVersion(ctx context.Context, id string, expected int64) error {
	r.deleteVersions = append(r.deleteVersions, expected)
	return r.MemorySCIMGroupRepository.DeleteVersion(ctx, id, expected)
}

type scimFixture struct {
	router *scim.Router
	token  string
	users  *versionRecordingUserRepo
	groups *versionRecordingGroupRepo
	exts   *probingExtRepo
	txn    *markingTransaction
}

func newSCIMFixture(t *testing.T) *scimFixture {
	t.Helper()
	users := &versionRecordingUserRepo{MemoryUserRepository: repository.NewMemoryUserRepository()}
	groups := &versionRecordingGroupRepo{MemorySCIMGroupRepository: repository.NewMemorySCIMGroupRepository()}
	exts := &probingExtRepo{MemorySCIMUserExtRepository: repository.NewMemorySCIMUserExtRepository()}
	txn := &markingTransaction{}

	deps := testsupport.UserServiceDeps(users, repository.NewMemoryOrgRepository(),
		defaultTenantConfigs{}, testsupport.NewMemberStore(users))
	deps.Transaction = txn
	userSvc := service.NewUserService(deps)

	plain := "scim-race-token"
	sum := sha256.Sum256([]byte(plain))
	tokens := &fakeTokenRepo{token: domain.SCIMToken{
		ID: "t1", TenantID: "t_test", Name: "test",
		TokenHash: hex.EncodeToString(sum[:]), CreatedAt: time.Now().UTC(),
	}}

	return &scimFixture{
		router: scim.NewRouter(userSvc.SCIMProvisioner(groups, exts), tokens),
		token:  plain, users: users, groups: groups, exts: exts, txn: txn,
	}
}

func requestWithHeaders(t *testing.T, router http.Handler, method, path, token, body string,
	headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/scim+json")
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func createUser(t *testing.T, f *scimFixture, email string) (string, string) {
	t.Helper()
	body := `{"userName":"` + email + `","emails":[{"value":"` + email + `"}],"password":"Str0ng!Pass"}`
	w := requestWithHeaders(t, f.router, http.MethodPost, "/scim/v2/Users", f.token, body, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create user status=%d body=%s", w.Code, w.Body.String())
	}
	id := decodeResourceID(t, w.Body.Bytes())
	return id, w.Header().Get("ETag")
}

func decodeResourceID(t *testing.T, raw []byte) string {
	t.Helper()
	var payload struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("decode resource: %v", err)
	}
	if payload.ID == "" {
		t.Fatalf("resource has no id: %s", raw)
	}
	return payload.ID
}

// TestSCIMCreateUserWritesExtInsideAccountTransaction 守护 ADMIN-19：
// 建号与 ext 行必须共享一次提交，依赖写要拿到事务上下文。
func TestSCIMCreateUserWritesExtInsideAccountTransaction(t *testing.T) {
	f := newSCIMFixture(t)
	id, _ := createUser(t, f, "ext-tx@example.com")

	if f.txn.commits != 1 {
		t.Fatalf("account transactions = %d, want 1", f.txn.commits)
	}
	if f.exts.saves != 1 || f.exts.savesInTx != 1 {
		t.Fatalf("ext saves=%d inTx=%d, want exactly one transactional save", f.exts.saves, f.exts.savesInTx)
	}
	if _, err := f.exts.GetByUserID(context.Background(), id); err != nil {
		t.Fatalf("ext row missing after create: %v", err)
	}
}

// TestSCIMDeleteUserPassesIfMatchVersionIntoDeleteTransaction 守护 ADMIN-19：
// If-Match 的版本不能只在 handler 里校验，必须带进删除事务做 CAS。
func TestSCIMDeleteUserPassesIfMatchVersionIntoDeleteTransaction(t *testing.T) {
	f := newSCIMFixture(t)

	conditionalID, etag := createUser(t, f, "ifmatch@example.com")
	if etag == "" {
		t.Fatal("create user did not return an ETag")
	}
	w := requestWithHeaders(t, f.router, http.MethodDelete, "/scim/v2/Users/"+conditionalID, f.token, "",
		map[string]string{"If-Match": etag})
	if w.Code != http.StatusNoContent {
		t.Fatalf("conditional delete status=%d body=%s", w.Code, w.Body.String())
	}
	if len(f.users.deleteVersions) != 1 || f.users.deleteVersions[0] != 1 {
		t.Fatalf("delete versions = %v, want the If-Match version 1", f.users.deleteVersions)
	}

	// 没有 If-Match 的请求保持无条件删除语义（期望版本 0）。
	plainID, _ := createUser(t, f, "unconditional@example.com")
	w = requestWithHeaders(t, f.router, http.MethodDelete, "/scim/v2/Users/"+plainID, f.token, "", nil)
	if w.Code != http.StatusNoContent {
		t.Fatalf("unconditional delete status=%d body=%s", w.Code, w.Body.String())
	}
	if len(f.users.deleteVersions) != 2 || f.users.deleteVersions[1] != 0 {
		t.Fatalf("delete versions = %v, want unconditional delete to pass 0", f.users.deleteVersions)
	}

	// `If-Match: *` 只要求资源存在，不该把删除钉在某个具体版本上。
	wildcardID, _ := createUser(t, f, "wildcard@example.com")
	w = requestWithHeaders(t, f.router, http.MethodDelete, "/scim/v2/Users/"+wildcardID, f.token, "",
		map[string]string{"If-Match": "*"})
	if w.Code != http.StatusNoContent {
		t.Fatalf("wildcard delete status=%d body=%s", w.Code, w.Body.String())
	}
	if len(f.users.deleteVersions) != 3 || f.users.deleteVersions[2] != 0 {
		t.Fatalf("delete versions = %v, want `*` to stay version-agnostic", f.users.deleteVersions)
	}
}

// TestSCIMDeleteUserStaleVersionInsideTransactionReturns412 守护 ADMIN-19：
// 预检通过、事务内版本已变时，删除必须失败并返回 412，而不是删掉新版。
func TestSCIMDeleteUserStaleVersionInsideTransactionReturns412(t *testing.T) {
	f := newSCIMFixture(t)
	id, etag := createUser(t, f, "cas-race@example.com")
	f.users.conflict = true

	w := requestWithHeaders(t, f.router, http.MethodDelete, "/scim/v2/Users/"+id, f.token, "",
		map[string]string{"If-Match": etag})
	if w.Code != http.StatusPreconditionFailed {
		t.Fatalf("status=%d body=%s, want 412 from the transactional CAS", w.Code, w.Body.String())
	}
	if len(f.users.deleteVersions) != 1 || f.users.deleteVersions[0] != 1 {
		t.Fatalf("delete versions = %v, want the If-Match version 1", f.users.deleteVersions)
	}
	if _, err := f.users.GetByID(domain.WithTenant(context.Background(), "t_test"), id); err != nil {
		t.Fatalf("conflicting delete must not remove the account: %v", err)
	}
}

// TestSCIMDeleteGroupPassesIfMatchVersionIntoDeleteTransaction 守护 ADMIN-19：
// 组的条件删除与成员变更同事务，版本判定不能停留在 handler。
func TestSCIMDeleteGroupPassesIfMatchVersionIntoDeleteTransaction(t *testing.T) {
	f := newSCIMFixture(t)
	w := requestWithHeaders(t, f.router, http.MethodPost, "/scim/v2/Groups", f.token,
		`{"displayName":"若版本删除"}`, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create group status=%d body=%s", w.Code, w.Body.String())
	}
	id := decodeResourceID(t, w.Body.Bytes())
	etag := w.Header().Get("ETag")
	if etag == "" {
		t.Fatal("create group did not return an ETag")
	}

	w = requestWithHeaders(t, f.router, http.MethodDelete, "/scim/v2/Groups/"+id, f.token, "",
		map[string]string{"If-Match": etag})
	if w.Code != http.StatusNoContent {
		t.Fatalf("conditional group delete status=%d body=%s", w.Code, w.Body.String())
	}
	if len(f.groups.deleteVersions) != 1 || f.groups.deleteVersions[0] != 1 {
		t.Fatalf("group delete versions = %v, want the If-Match version 1", f.groups.deleteVersions)
	}
}

// TestSCIMDeleteGroupStaleVersionIsRejected 守护 ADMIN-19：
// 过期版本的条件删除返回冲突，且组不会被删掉。
func TestSCIMDeleteGroupStaleVersionIsRejected(t *testing.T) {
	f := newSCIMFixture(t)
	w := requestWithHeaders(t, f.router, http.MethodPost, "/scim/v2/Groups", f.token,
		`{"displayName":"过期版本"}`, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create group status=%d body=%s", w.Code, w.Body.String())
	}
	id := decodeResourceID(t, w.Body.Bytes())

	// 成员变更是版本推进的写路径；随后用旧 ETag 删除必须被拒绝。
	w = requestWithHeaders(t, f.router, http.MethodPatch, "/scim/v2/Groups/"+id, f.token,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"新名字"}]}`, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("patch group status=%d body=%s", w.Code, w.Body.String())
	}

	w = requestWithHeaders(t, f.router, http.MethodDelete, "/scim/v2/Groups/"+id, f.token, "",
		map[string]string{"If-Match": `"1"`})
	if w.Code != http.StatusPreconditionFailed {
		t.Fatalf("stale If-Match must be rejected with 412, got %d body=%s", w.Code, w.Body.String())
	}
	if _, err := f.groups.GetByID(context.Background(), id); err != nil {
		t.Fatalf("stale delete must not remove the group: %v", err)
	}
}
