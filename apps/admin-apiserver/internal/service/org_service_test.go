package service_test

import (
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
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
