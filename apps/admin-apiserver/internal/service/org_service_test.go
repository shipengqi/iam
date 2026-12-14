package service_test

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/uow"
)

func orgCtx() context.Context {
	return domain.WithTenant(context.Background(), "t_1")
}

func TestOrgCreateRootAndChild(t *testing.T) {
	repo := repository.NewMemoryOrgRepository()
	svc := service.NewOrgService(repo, testsupport.NoopUnitOfWork{})
	ctx := orgCtx()

	root, err := svc.Create(ctx, service.OrgCreateInput{Name: "总部", Code: "hq"})
	if err != nil {
		t.Fatal(err)
	}
	if root.Path != "/"+root.ID {
		t.Fatalf("root path = %q, id = %q", root.Path, root.ID)
	}

	child, err := svc.Create(ctx, service.OrgCreateInput{ParentID: root.ID, Name: "研发部", Code: "rd"})
	if err != nil {
		t.Fatal(err)
	}
	if child.ParentID != root.ID || child.Path != root.Path+"/"+child.ID {
		t.Fatalf("child = %+v", child)
	}
}

func TestOrgCreateEnforcesDepthLimit(t *testing.T) {
	svc := service.NewOrgService(repository.NewMemoryOrgRepository(), testsupport.NoopUnitOfWork{})
	ctx := orgCtx()

	parent, err := svc.Create(ctx, service.OrgCreateInput{Name: "根", Code: "root"})
	if err != nil {
		t.Fatal(err)
	}
	// 根 depth=0；再建 5 级子组织到 depth=5，仍在上限内。
	for level := 1; level <= repository.MaxOrgDepth; level++ {
		parent, err = svc.Create(ctx, service.OrgCreateInput{ParentID: parent.ID, Name: "子", Code: fmt.Sprintf("level-%d", level)})
		if err != nil {
			t.Fatalf("depth %d should be allowed: %v", level, err)
		}
	}

	_, err = svc.Create(ctx, service.OrgCreateInput{ParentID: parent.ID, Name: "超限", Code: "too-deep"})
	apiErr, ok := err.(*response.APIError)
	if !ok || apiErr.Code != response.CodeOrgDepthLimit {
		t.Fatalf("expected ORG_DEPTH_LIMIT, got %v", err)
	}
	assertDepthLimitDetails(t, apiErr)
}

func TestOrgMoveEnforcesDepthLimit(t *testing.T) {
	svc := service.NewOrgService(repository.NewMemoryOrgRepository(), testsupport.NoopUnitOfWork{})
	ctx := orgCtx()

	deep, err := svc.Create(ctx, service.OrgCreateInput{Name: "主根", Code: "main-root"})
	if err != nil {
		t.Fatal(err)
	}
	for level := 1; level <= repository.MaxOrgDepth; level++ {
		deep, err = svc.Create(ctx, service.OrgCreateInput{ParentID: deep.ID, Name: "子", Code: fmt.Sprintf("deep-%d", level)})
		if err != nil {
			t.Fatal(err)
		}
	}
	otherRoot, err := svc.Create(ctx, service.OrgCreateInput{Name: "另一根", Code: "other-root"})
	if err != nil {
		t.Fatal(err)
	}

	_, err = svc.Move(ctx, otherRoot.ID, deep.ID)
	apiErr, ok := err.(*response.APIError)
	if !ok || apiErr.Code != response.CodeOrgDepthLimit {
		t.Fatalf("expected ORG_DEPTH_LIMIT, got %v", err)
	}
	assertDepthLimitDetails(t, apiErr)
}

func assertDepthLimitDetails(t *testing.T, apiErr *response.APIError) {
	t.Helper()
	details, ok := apiErr.Details.(map[string]int)
	if !ok || details["max"] != repository.MaxOrgDepth {
		t.Fatalf("depth limit details = %#v, want max=%d", apiErr.Details, repository.MaxOrgDepth)
	}
}

func TestOrgCreateMissingParent(t *testing.T) {
	svc := service.NewOrgService(repository.NewMemoryOrgRepository(), testsupport.NoopUnitOfWork{})
	_, err := svc.Create(orgCtx(), service.OrgCreateInput{ParentID: "missing", Name: "X", Code: "x"})
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeNotFound {
		t.Fatalf("expected NOT_FOUND, got %v", err)
	}
}

func TestOrgCreateDuplicateCode(t *testing.T) {
	svc := service.NewOrgService(repository.NewMemoryOrgRepository(), testsupport.NoopUnitOfWork{})
	if _, err := svc.Create(orgCtx(), service.OrgCreateInput{Name: "A", Code: "dup"}); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Create(orgCtx(), service.OrgCreateInput{Name: "B", Code: "dup"})
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeConflict {
		t.Fatalf("expected CONFLICT, got %v", err)
	}
}

func TestOrgCreateValidatesCodeFormat(t *testing.T) {
	svc := service.NewOrgService(repository.NewMemoryOrgRepository(), testsupport.NoopUnitOfWork{})

	invalid := []string{"", "算法组", "RD", "rd team", "-rd", "_rd", "rd:team", strings.Repeat("a", 65)}
	for _, code := range invalid {
		_, err := svc.Create(orgCtx(), service.OrgCreateInput{Name: "X", Code: code})
		if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeValidation {
			t.Fatalf("code %q: expected VALIDATION, got %v", code, err)
		}
	}

	for _, code := range []string{"rd", "rd-team_2", "123", strings.Repeat("a", 64)} {
		if _, err := svc.Create(orgCtx(), service.OrgCreateInput{Name: "X", Code: code}); err != nil {
			t.Fatalf("code %q should be accepted: %v", code, err)
		}
	}
}

func TestOrgMoveRewritesDescendants(t *testing.T) {
	repo := repository.NewMemoryOrgRepository()
	svc := service.NewOrgService(repo, testsupport.NoopUnitOfWork{})
	ctx := orgCtx()

	hq, _ := svc.Create(ctx, service.OrgCreateInput{Name: "总部", Code: "hq"})
	rd, _ := svc.Create(ctx, service.OrgCreateInput{ParentID: hq.ID, Name: "研发", Code: "rd"})
	backend, _ := svc.Create(ctx, service.OrgCreateInput{ParentID: rd.ID, Name: "后端", Code: "backend"})
	branch, _ := svc.Create(ctx, service.OrgCreateInput{Name: "分支", Code: "branch"})

	moved, err := svc.Move(ctx, rd.ID, branch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if moved.Path != branch.Path+"/"+rd.ID {
		t.Fatalf("moved path = %q", moved.Path)
	}
	gotBackend, err := svc.Get(ctx, backend.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := moved.Path + "/" + backend.ID
	if gotBackend.Path != want {
		t.Fatalf("descendant path = %q, want %q", gotBackend.Path, want)
	}
}

func TestOrgMoveUnderDescendantRejected(t *testing.T) {
	repo := repository.NewMemoryOrgRepository()
	svc := service.NewOrgService(repo, testsupport.NoopUnitOfWork{})
	ctx := orgCtx()

	hq, _ := svc.Create(ctx, service.OrgCreateInput{Name: "总部", Code: "hq"})
	rd, _ := svc.Create(ctx, service.OrgCreateInput{ParentID: hq.ID, Name: "研发", Code: "rd"})

	_, err := svc.Move(ctx, hq.ID, rd.ID)
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeOrgCycle {
		t.Fatalf("expected ORG_CYCLE, got %v", err)
	}
	_, err = svc.Move(ctx, hq.ID, hq.ID)
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeOrgCycle {
		t.Fatalf("self move: expected ORG_CYCLE, got %v", err)
	}
}

func TestOrgMoveToRoot(t *testing.T) {
	repo := repository.NewMemoryOrgRepository()
	svc := service.NewOrgService(repo, testsupport.NoopUnitOfWork{})
	ctx := orgCtx()
	hq, _ := svc.Create(ctx, service.OrgCreateInput{Name: "总部", Code: "hq"})
	rd, _ := svc.Create(ctx, service.OrgCreateInput{ParentID: hq.ID, Name: "研发", Code: "rd"})

	moved, err := svc.Move(ctx, rd.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if moved.Path != "/"+rd.ID || moved.ParentID != "" {
		t.Fatalf("root move wrong: %+v", moved)
	}
}

func TestOrgDeleteConstraints(t *testing.T) {
	repo := repository.NewMemoryOrgRepository()
	svc := service.NewOrgService(repo, testsupport.NoopUnitOfWork{})
	ctx := orgCtx()
	hq, _ := svc.Create(ctx, service.OrgCreateInput{Name: "总部", Code: "hq"})
	svc.Create(ctx, service.OrgCreateInput{ParentID: hq.ID, Name: "研发", Code: "rd"})

	if err := svc.Delete(ctx, hq.ID); err == nil {
		t.Fatal("delete org with children should fail")
	} else if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeOrgHasChildren {
		t.Fatalf("expected ORG_HAS_CHILDREN, got %v", err)
	}

	leaf, _ := svc.Create(ctx, service.OrgCreateInput{Name: "空部门", Code: "empty"})
	repo.SetUserCount(leaf.ID, 3)
	if err := svc.Delete(ctx, leaf.ID); err == nil {
		t.Fatal("delete org with users should fail")
	} else if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeOrgHasUsers {
		t.Fatalf("expected ORG_HAS_USERS, got %v", err)
	}

	repo.SetUserCount(leaf.ID, 0)
	if err := svc.Delete(ctx, leaf.ID); err != nil {
		t.Fatalf("delete empty org failed: %v", err)
	}
}

func TestOrgDescendants(t *testing.T) {
	repo := repository.NewMemoryOrgRepository()
	svc := service.NewOrgService(repo, testsupport.NoopUnitOfWork{})
	ctx := orgCtx()
	hq, _ := svc.Create(ctx, service.OrgCreateInput{Name: "总部", Code: "hq"})
	svc.Create(ctx, service.OrgCreateInput{ParentID: hq.ID, Name: "研发", Code: "rd"})
	svc.Create(ctx, service.OrgCreateInput{ParentID: hq.ID, Name: "财务", Code: "fin"})
	svc.Create(ctx, service.OrgCreateInput{Name: "其他", Code: "other"})

	list, err := svc.Descendants(ctx, hq.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 { // 自身 + 2 子节点
		t.Fatalf("descendants = %d, want 3", len(list))
	}
}

// orgTxMark 标记「回调运行在事务内」：组织的读、计数与删除必须都看到它。
type orgTxMark struct{}

// markingUnitOfWork 只做标记与记录，不提供数据库事务；生产适配器是 uow.Store。
type markingUnitOfWork struct {
	action  string
	calls   int
	ranFn   bool
	inTxVal json.RawMessage
}

func (u *markingUnitOfWork) Execute(ctx context.Context, req uow.Request,
	fn func(context.Context) (json.RawMessage, error)) (uow.Result, error) {
	u.calls++
	u.action = req.Action
	value, err := fn(context.WithValue(ctx, orgTxMark{}, true))
	u.ranFn = true
	u.inTxVal = value
	return uow.Result{Value: value}, err
}

// probingOrgRepo 记录每次读/写是否带事务标记：任何一次在事务外就是两次提交。
type probingOrgRepo struct {
	repository.OrgRepository
	unmarkedCalls []string
}

func (p *probingOrgRepo) probe(ctx context.Context, op string) {
	if ctx.Value(orgTxMark{}) == nil {
		p.unmarkedCalls = append(p.unmarkedCalls, op)
	}
}

func (p *probingOrgRepo) GetByID(ctx context.Context, id string) (*domain.Org, error) {
	p.probe(ctx, "GetByID")
	return p.OrgRepository.GetByID(ctx, id)
}

func (p *probingOrgRepo) CountChildren(ctx context.Context, path string) (int64, error) {
	p.probe(ctx, "CountChildren")
	return p.OrgRepository.CountChildren(ctx, path)
}

func (p *probingOrgRepo) CountUsers(ctx context.Context, id string) (int64, error) {
	p.probe(ctx, "CountUsers")
	return p.OrgRepository.CountUsers(ctx, id)
}

func (p *probingOrgRepo) Delete(ctx context.Context, id string) error {
	p.probe(ctx, "Delete")
	return p.OrgRepository.Delete(ctx, id)
}

// TestOrgDeleteRunsCountsAndDeleteInOneTransaction 守护 ADMIN-19：
// 「无子组织、无成员」的判定与删除必须同事务，否则并发建子节点仍会删成功。
func TestOrgDeleteRunsCountsAndDeleteInOneTransaction(t *testing.T) {
	base := repository.NewMemoryOrgRepository()
	repo := &probingOrgRepo{OrgRepository: base}
	unit := &markingUnitOfWork{}
	svc := service.NewOrgService(repo, unit)
	ctx := orgCtx()

	hq, err := svc.Create(ctx, service.OrgCreateInput{Name: "总部", Code: "hq"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create(ctx, service.OrgCreateInput{ParentID: hq.ID, Name: "研发", Code: "rd"}); err != nil {
		t.Fatal(err)
	}
	leaf, err := svc.Create(ctx, service.OrgCreateInput{Name: "空部门", Code: "empty"})
	if err != nil {
		t.Fatal(err)
	}

	// Create 也走同一个 UoW，计数从删除这一步重新开始。
	unit.calls, unit.action, unit.ranFn = 0, "", false
	if err := svc.Delete(ctx, leaf.ID); err != nil {
		t.Fatal(err)
	}
	if unit.calls != 1 || unit.action != "org.delete" || !unit.ranFn {
		t.Fatalf("unit of work = %+v, want one org.delete callback", unit)
	}
	if len(repo.unmarkedCalls) != 0 {
		t.Fatalf("org delete touched storage outside the transaction: %v", repo.unmarkedCalls)
	}

	// 约束失败也必须在事务回调里判定，而不是先读后写两次提交。
	repo.unmarkedCalls = nil
	if err := svc.Delete(ctx, hq.ID); err == nil {
		t.Fatal("delete of a parent org must fail")
	}
	if len(repo.unmarkedCalls) != 0 {
		t.Fatalf("org delete checks ran outside the transaction: %v", repo.unmarkedCalls)
	}
}
