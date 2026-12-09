package repository_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository/orgpath"
	"github.com/iam-platform/iam/packages/go/domain"
)

func seedOrg(t *testing.T, r *repository.MemoryOrgRepository, id, code, path string) {
	t.Helper()
	if err := r.Create(context.Background(), &domain.Org{
		ID: id, TenantID: "t_1", Code: code, Path: path, Name: code,
	}); err != nil {
		t.Fatalf("seed %s: %v", id, err)
	}
}

func TestMemoryOrgListDescendants(t *testing.T) {
	r := repository.NewMemoryOrgRepository()
	ctx := context.Background()
	seedOrg(t, r, "root", "root", "/root")
	seedOrg(t, r, "c1", "c1", "/root/c1")
	seedOrg(t, r, "c2", "c2", "/root/c2")
	seedOrg(t, r, "g1", "g1", "/root/c1/g1")
	seedOrg(t, r, "other", "other", "/other")

	list, err := r.ListDescendants(ctx, "/root")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 4 {
		t.Fatalf("descendants = %d, want 4", len(list))
	}
	for _, o := range list {
		if o.ID == "other" {
			t.Fatal("unrelated org included")
		}
	}
}

func TestMemoryOrgListFiltersBySearch(t *testing.T) {
	r := repository.NewMemoryOrgRepository()
	ctx := context.Background()
	seedOrg(t, r, "root", "研发中心", "/root")
	seedOrg(t, r, "child", "算法组", "/root/child")
	seedOrg(t, r, "other", "市场部", "/other")

	list, err := r.ListByTenant(ctx, "算法", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != "child" {
		t.Fatalf("search result = %+v, want only child", list)
	}
	list, err = r.ListByTenant(ctx, "市场", 0, 10)
	if err != nil || len(list) != 1 || list[0].ID != "other" {
		t.Fatalf("second search = %+v, want only other; err=%v", list, err)
	}
}

func TestMemoryOrgRewritePathsOnMove(t *testing.T) {
	r := repository.NewMemoryOrgRepository()
	ctx := context.Background()
	seedOrg(t, r, "a", "a", "/a")
	seedOrg(t, r, "b", "b", "/b")
	seedOrg(t, r, "bc", "bc", "/b/c")
	seedOrg(t, r, "bcd", "bcd", "/b/c/d")

	// 把 /b 移动到 /a 下：/b → /a/b
	oldPrefix := "/b"
	newPrefix := orgpath.Reparent(oldPrefix, "/a", "b")
	if newPrefix != "/a/b" {
		t.Fatalf("newPrefix = %q", newPrefix)
	}
	if err := r.RewritePaths(ctx, oldPrefix, newPrefix); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ id, want string }{
		{"b", "/a/b"},
		{"bc", "/a/b/c"},
		{"bcd", "/a/b/c/d"},
		{"a", "/a"},
	} {
		o, err := r.GetByID(ctx, tc.id)
		if err != nil {
			t.Fatalf("get %s: %v", tc.id, err)
		}
		if o.Path != tc.want {
			t.Errorf("%s path = %q, want %q", tc.id, o.Path, tc.want)
		}
	}
}

func TestMemoryOrgDuplicateCode(t *testing.T) {
	r := repository.NewMemoryOrgRepository()
	ctx := context.Background()
	seedOrg(t, r, "a", "sales", "/a")
	err := r.Create(ctx, &domain.Org{ID: "b", TenantID: "t_1", Code: "sales", Path: "/b"})
	if err != repository.ErrDuplicateCode {
		t.Fatalf("expected ErrDuplicateCode, got %v", err)
	}
}

func TestMemoryOrgCountChildren(t *testing.T) {
	r := repository.NewMemoryOrgRepository()
	ctx := context.Background()
	seedOrg(t, r, "root", "root", "/root")
	seedOrg(t, r, "c1", "c1", "/root/c1")
	seedOrg(t, r, "g1", "g1", "/root/c1/g1")
	n, err := r.CountChildren(ctx, "/root")
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("children = %d, want 2", n)
	}
}
