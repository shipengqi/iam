package service_test

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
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
	svc := service.NewOrgService(repo, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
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
	svc := service.NewOrgService(repository.NewMemoryOrgRepository(), testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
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
	svc := service.NewOrgService(repository.NewMemoryOrgRepository(), testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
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
	svc := service.NewOrgService(repository.NewMemoryOrgRepository(), testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
	_, err := svc.Create(orgCtx(), service.OrgCreateInput{ParentID: "missing", Name: "X", Code: "x"})
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeNotFound {
		t.Fatalf("expected NOT_FOUND, got %v", err)
	}
}

func TestOrgCreateDuplicateCode(t *testing.T) {
	svc := service.NewOrgService(repository.NewMemoryOrgRepository(), testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
	if _, err := svc.Create(orgCtx(), service.OrgCreateInput{Name: "A", Code: "dup"}); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Create(orgCtx(), service.OrgCreateInput{Name: "B", Code: "dup"})
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeConflict {
		t.Fatalf("expected CONFLICT, got %v", err)
	}
}

func TestOrgCreateValidatesCodeFormat(t *testing.T) {
	svc := service.NewOrgService(repository.NewMemoryOrgRepository(), testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})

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
	svc := service.NewOrgService(repo, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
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
	svc := service.NewOrgService(repo, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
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
	svc := service.NewOrgService(repo, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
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
	svc := service.NewOrgService(repo, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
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
	svc := service.NewOrgService(repo, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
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
	svc := service.NewOrgService(repo, unit, testsupport.TenantWideScope{})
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

// fixedScope 是 ScopeResolver 的静态替身：按测试给定的范围回答，不读策略表。
type fixedScope struct{ scope datascope.Scope }

func (f fixedScope) ResolveContext(context.Context, string, string) (datascope.Scope, error) {
	return f.scope, nil
}

func (f fixedScope) Resolve(context.Context, string, string, string) (datascope.Scope, error) {
	return f.scope, nil
}

// ADMIN-16: Move 的深度上限必须约束整棵子树，而不是只看被移动节点自身。
func TestOrgMoveChecksSubtreeDepth(t *testing.T) {
	repo := repository.NewMemoryOrgRepository()
	svc := service.NewOrgService(repo, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
	ctx := orgCtx()

	// r1 -> a -> b -> c：a 的子树高度为 2。
	r1, _ := svc.Create(ctx, service.OrgCreateInput{Name: "根1", Code: "r1"})
	a, _ := svc.Create(ctx, service.OrgCreateInput{ParentID: r1.ID, Name: "A", Code: "a"})
	b, _ := svc.Create(ctx, service.OrgCreateInput{ParentID: a.ID, Name: "B", Code: "b"})
	c, _ := svc.Create(ctx, service.OrgCreateInput{ParentID: b.ID, Name: "C", Code: "c"})

	// r2 -> x1 -> x2 -> x3：x2 深度 2，x3 深度 3。
	r2, _ := svc.Create(ctx, service.OrgCreateInput{Name: "根2", Code: "r2"})
	x1, _ := svc.Create(ctx, service.OrgCreateInput{ParentID: r2.ID, Name: "X1", Code: "x1"})
	x2, _ := svc.Create(ctx, service.OrgCreateInput{ParentID: x1.ID, Name: "X2", Code: "x2"})
	x3, _ := svc.Create(ctx, service.OrgCreateInput{ParentID: x2.ID, Name: "X3", Code: "x3"})

	// a（高度 2）移到 x3（深度 3）下：新深度 4，最深后代 4+2=6 > MaxOrgDepth。
	_, err := svc.Move(ctx, a.ID, x3.ID)
	apiErr, ok := err.(*response.APIError)
	if !ok || apiErr.Code != response.CodeOrgDepthLimit {
		t.Fatalf("expected ORG_DEPTH_LIMIT, got %v", err)
	}
	assertDepthLimitDetails(t, apiErr)
	// 拒绝后树保持原样，不能只改写一部分 path。
	gotA, _ := svc.Get(ctx, a.ID)
	if gotA.Path != r1.Path+"/"+a.ID {
		t.Fatalf("rejected move mutated org path: %q", gotA.Path)
	}
	gotC, _ := svc.Get(ctx, c.ID)
	if gotC.Path != a.Path+"/"+b.ID+"/"+c.ID {
		t.Fatalf("rejected move mutated descendant path: %q", gotC.Path)
	}

	// a 移到 x2（深度 2）下：新深度 3，最深后代 3+2=5 == MaxOrgDepth，允许。
	moved, err := svc.Move(ctx, a.ID, x2.ID)
	if err != nil {
		t.Fatalf("move at exact depth limit should succeed: %v", err)
	}
	if moved.Path != x2.Path+"/"+a.ID {
		t.Fatalf("moved path = %q", moved.Path)
	}
	gotC, _ = svc.Get(ctx, c.ID)
	if gotC.Path != moved.Path+"/"+b.ID+"/"+c.ID {
		t.Fatalf("descendant path after move = %q", gotC.Path)
	}
}

// ADR-0015: 组织树结构写操作（Create / Move / Delete）统一要求租户级权限（TenantWide），
// 组织级管理员即使覆盖来源与目标父节点也不能改动组织树结构。
func TestOrgTreeMutationsRequireTenantWideAuthority(t *testing.T) {
	repo := repository.NewMemoryOrgRepository()
	wide := service.NewOrgService(repo, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
	ctx := orgCtx()

	hq, _ := wide.Create(ctx, service.OrgCreateInput{Name: "总部", Code: "hq"})
	rd, _ := wide.Create(ctx, service.OrgCreateInput{ParentID: hq.ID, Name: "研发", Code: "rd"})
	rd2, _ := wide.Create(ctx, service.OrgCreateInput{ParentID: hq.ID, Name: "平台", Code: "platform"})
	other, _ := wide.Create(ctx, service.OrgCreateInput{Name: "其他", Code: "other"})

	scoped := service.NewOrgService(repo, testsupport.NoopUnitOfWork{}, fixedScope{scope: datascope.Scope{
		TenantID: "t_1",
		Orgs:     map[string]bool{hq.ID: true, rd.ID: true, rd2.ID: true},
	}})

	// Create（含根组织与范围内子组织）拒绝组织级调用方。
	for _, parentID := range []string{"", hq.ID, other.ID} {
		if _, err := scoped.Create(ctx, service.OrgCreateInput{ParentID: parentID, Name: "新建", Code: "sub-" + parentID}); err == nil {
			t.Fatalf("org-scoped create under %q should be forbidden", parentID)
		} else if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeForbidden {
			t.Fatalf("create under %q: expected FORBIDDEN, got %v", parentID, err)
		}
	}
	// Move（无论目标在范围内、范围外还是根节点）均拒绝组织级调用方。
	for _, parentID := range []string{rd.ID, other.ID, "org_not_exist", ""} {
		if _, err := scoped.Move(ctx, rd2.ID, parentID); err == nil {
			t.Fatalf("org-scoped move to %q should be forbidden", parentID)
		} else if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeForbidden {
			t.Fatalf("move to %q: expected FORBIDDEN, got %v", parentID, err)
		}
	}
	// Delete 拒绝组织级调用方。
	if err := scoped.Delete(ctx, rd2.ID); err == nil {
		t.Fatal("org-scoped delete should be forbidden")
	} else if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeForbidden {
		t.Fatalf("delete: expected FORBIDDEN, got %v", err)
	}
	// 被拒绝的写操作不能改动组织树。
	got, _ := wide.Get(ctx, rd2.ID)
	if got.Path != hq.Path+"/"+rd2.ID {
		t.Fatalf("forbidden move mutated org path: %q", got.Path)
	}

	// 租户级调用方可执行移动与删除。
	moved, err := wide.Move(ctx, rd2.ID, rd.ID)
	if err != nil || moved.Path != rd.Path+"/"+rd2.ID {
		t.Fatalf("tenant-wide move failed: %+v, %v", moved, err)
	}
	if moved, err = wide.Move(ctx, rd2.ID, ""); err != nil || moved.Path != "/"+rd2.ID {
		t.Fatalf("tenant-wide move to root failed: %+v, %v", moved, err)
	}
}

func TestOrgListAndDescendantsFilterByScopeBeforePagination(t *testing.T) {
	repo := repository.NewMemoryOrgRepository()
	wide := service.NewOrgService(repo, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
	ctx := orgCtx()

	a, _ := wide.Create(ctx, service.OrgCreateInput{Name: "A", Code: "a"})
	a1, _ := wide.Create(ctx, service.OrgCreateInput{ParentID: a.ID, Name: "A1", Code: "a1"})
	a2, _ := wide.Create(ctx, service.OrgCreateInput{ParentID: a.ID, Name: "A2", Code: "a2"})
	b, _ := wide.Create(ctx, service.OrgCreateInput{Name: "B", Code: "b"})

	// 仅获准查看 a 与 a1（不包含 a2 与 b）。
	scoped := service.NewOrgService(repo, testsupport.NoopUnitOfWork{}, fixedScope{scope: datascope.Scope{
		TenantID: "t_1",
		Orgs:     map[string]bool{a.ID: true, a1.ID: true},
	}})

	// List 分页前过滤：limit=2 应拿到全部 2 个获准组织，不泄露 b 或 a2。
	got, err := scoped.List(ctx, "", 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != a.ID || got[1].ID != a1.ID {
		t.Fatalf("scoped list = %+v, want [%s, %s]", got, a.ID, a1.ID)
	}
	page2, err := scoped.List(ctx, "", 1, 2)
	if err != nil || len(page2) != 1 || page2[0].ID != a1.ID {
		t.Fatalf("scoped list page2 = %+v, %v, want [%s]", page2, err, a1.ID)
	}

	// Descendants 只返回获准节点，不泄露被排除的 a2。
	desc, err := scoped.Descendants(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(desc) != 2 || desc[0].ID != a.ID || desc[1].ID != a1.ID {
		t.Fatalf("scoped descendants = %+v, want [%s, %s]", desc, a.ID, a1.ID)
	}

	// inherit=false 仅持有 a 时，Descendants 不得泄露任何子节点。
	onlyA := service.NewOrgService(repo, testsupport.NoopUnitOfWork{}, fixedScope{scope: datascope.Scope{
		TenantID: "t_1",
		Orgs:     map[string]bool{a.ID: true},
	}})
	desc, err = onlyA.Descendants(ctx, a.ID)
	if err != nil || len(desc) != 1 || desc[0].ID != a.ID {
		t.Fatalf("non-inheriting descendants = %+v, %v, want only [%s]", desc, err, a.ID)
	}

	// 范围外 org 的 Get / Descendants / MFA Policy 一律 403。
	if _, err := scoped.Get(ctx, b.ID); err == nil {
		t.Fatal("out-of-scope Get should fail")
	}
	if _, err := scoped.Descendants(ctx, b.ID); err == nil {
		t.Fatal("out-of-scope Descendants should fail")
	}
	if _, err := scoped.GetMFAPolicy(ctx, a2.ID); err == nil {
		t.Fatal("out-of-scope GetMFAPolicy should fail")
	}
	if _, err := scoped.UpdateMFAPolicy(ctx, a2.ID, domain.OrgMFAPolicy{RequireMFA: true}); err == nil {
		t.Fatal("out-of-scope UpdateMFAPolicy should fail")
	}
	// 范围内 org 的 MFA Policy 可读写。
	if _, err := scoped.UpdateMFAPolicy(ctx, a1.ID, domain.OrgMFAPolicy{RequireMFA: true, AllowedFactors: []string{"totp"}}); err != nil {
		t.Fatalf("in-scope UpdateMFAPolicy failed: %v", err)
	}
}

func TestOrgUpdateMFAPolicyRunsInsideUnitOfWork(t *testing.T) {
	base := repository.NewMemoryOrgRepository()
	repo := &probingOrgRepo{OrgRepository: base}
	unit := &markingUnitOfWork{}
	svc := service.NewOrgService(repo, unit, testsupport.TenantWideScope{})
	ctx := orgCtx()

	org, err := svc.Create(ctx, service.OrgCreateInput{Name: "研发", Code: "rd"})
	if err != nil {
		t.Fatal(err)
	}
	unit.calls, unit.action, unit.ranFn = 0, "", false
	repo.unmarkedCalls = nil

	if _, err := svc.UpdateMFAPolicy(ctx, org.ID, domain.OrgMFAPolicy{RequireMFA: true, AllowedFactors: []string{"totp"}}); err != nil {
		t.Fatal(err)
	}
	if unit.calls != 1 || unit.action != "org.mfa_policy.update" || !unit.ranFn {
		t.Fatalf("unit of work = %+v, want one org.mfa_policy.update callback", unit)
	}
	if len(repo.unmarkedCalls) != 0 {
		t.Fatalf("UpdateMFAPolicy touched storage outside transaction: %v", repo.unmarkedCalls)
	}
}
