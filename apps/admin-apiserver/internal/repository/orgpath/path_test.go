package orgpath_test

import (
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository/orgpath"
)

func TestRootAndChildPath(t *testing.T) {
	root := orgpath.RootPath("root")
	if root != "/root" {
		t.Fatalf("root = %q", root)
	}
	child := orgpath.ChildPath(root, "child")
	if child != "/root/child" {
		t.Fatalf("child = %q", child)
	}
	grand := orgpath.ChildPath(child, "leaf")
	if grand != "/root/child/leaf" {
		t.Fatalf("grand = %q", grand)
	}
}

func TestChildPathWithEmptyParent(t *testing.T) {
	if got := orgpath.ChildPath("", "x"); got != "/x" {
		t.Fatalf("got %q, want /x", got)
	}
}

func TestDepth(t *testing.T) {
	cases := map[string]int{
		"/root":           0,
		"/root/child":     1,
		"/root/child/leaf": 2,
		"":                0,
	}
	for path, want := range cases {
		if got := orgpath.Depth(path); got != want {
			t.Errorf("Depth(%q) = %d, want %d", path, got, want)
		}
	}
}

func TestIsDescendantOf(t *testing.T) {
	if !orgpath.IsDescendantOf("/root/child/leaf", "/root") {
		t.Error("deep descendant not detected")
	}
	if orgpath.IsDescendantOf("/root", "/root") {
		t.Error("self should not be descendant")
	}
	if orgpath.IsDescendantOf("/root2", "/root") {
		t.Error("sibling prefix should not match")
	}
	if orgpath.IsDescendantOf("/rootx/child", "/root") {
		t.Error("/rootx must not match /root")
	}
	if orgpath.IsDescendantOf("/child", "") {
		t.Error("empty ancestor should be ignored")
	}
}

func TestIsSelfOrDescendant(t *testing.T) {
	if !orgpath.IsSelfOrDescendant("/root", "/root") {
		t.Error("self should match")
	}
	if !orgpath.IsSelfOrDescendant("/root/c", "/root") {
		t.Error("descendant should match")
	}
	if orgpath.IsSelfOrDescendant("/other", "/root") {
		t.Error("unrelated should not match")
	}
}

func TestParentPath(t *testing.T) {
	cases := map[string]string{
		"/root":       "",
		"/root/child": "/root",
		"/a/b/c":      "/a/b",
	}
	for path, want := range cases {
		if got := orgpath.ParentPath(path); got != want {
			t.Errorf("ParentPath(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestReparent(t *testing.T) {
	got := orgpath.Reparent("/a/b", "/x", "b")
	if got != "/x/b" {
		t.Fatalf("reparent = %q, want /x/b", got)
	}
}

func TestRewriteDescendantPath(t *testing.T) {
	cases := []struct{ path, oldPrefix, newPrefix, want string }{
		{"/a/b", "/a/b", "/x/b", "/x/b"},
		{"/a/b/c", "/a/b", "/x/b", "/x/b/c"},
		{"/a/b/c/d", "/a/b", "/x/b", "/x/b/c/d"},
		{"/a/other", "/a/b", "/x/b", "/a/other"},
	}
	for _, c := range cases {
		if got := orgpath.RewriteDescendantPath(c.path, c.oldPrefix, c.newPrefix); got != c.want {
			t.Errorf("Rewrite(%q, %q, %q) = %q, want %q", c.path, c.oldPrefix, c.newPrefix, got, c.want)
		}
	}
}

func TestLastID(t *testing.T) {
	if got := orgpath.LastID("/root/child/leaf"); got != "leaf" {
		t.Fatalf("LastID = %q", got)
	}
	if got := orgpath.LastID("/root"); got != "root" {
		t.Fatalf("LastID = %q", got)
	}
}
