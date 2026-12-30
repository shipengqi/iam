package scim

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

type pushdownTestSource struct {
	resources  []any
	page       pageResult
	supported  bool
	pageCalls  int
	allCalls   int
	lastQuery  pageQuery
	pageErr    error
	allErr     error
	pageResult bool
}

func (s *pushdownTestSource) All(context.Context) ([]any, error) {
	s.allCalls++
	if s.allErr != nil {
		return nil, s.allErr
	}
	return s.resources, nil
}

func (s *pushdownTestSource) listPage(_ context.Context, query pageQuery) (pageResult, bool, error) {
	s.pageCalls++
	s.lastQuery = query
	if s.pageErr != nil {
		return pageResult{}, false, s.pageErr
	}
	if !s.supported {
		return pageResult{}, false, nil
	}
	return s.page, true, nil
}

func TestListUsesPushdownPageAndProjectsOnlyReturnedResources(t *testing.T) {
	var projected int
	source := &pushdownTestSource{
		supported: true,
		page: pageResult{
			resources: []any{testUser("u2", "bob", "Bob Wu", true)},
			total:     42,
		},
		resources: []any{testUser("u1", "alice", "Alice", true)},
	}
	lister := &queryLister{source: source, projectCount: &projected}
	page, err := lister.List(context.Background(), Criteria{
		Filter: `userName eq "bob"`, SortBy: "userName", SortOrder: "desc",
		Attributes: []string{"userName"}, StartIndex: 3, Count: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if source.pageCalls != 1 || source.allCalls != 0 {
		t.Fatalf("pageCalls=%d allCalls=%d, want 1/0", source.pageCalls, source.allCalls)
	}
	if source.lastQuery.offset != 2 || source.lastQuery.limit != 2 {
		t.Fatalf("pushdown offset/limit = %d/%d, want 2/2", source.lastQuery.offset, source.lastQuery.limit)
	}
	if source.lastQuery.sortBy != "username" || source.lastQuery.sortOrder != "desc" {
		t.Fatalf("pushdown sort = %q/%q", source.lastQuery.sortBy, source.lastQuery.sortOrder)
	}
	if source.lastQuery.node == nil || source.lastQuery.node.attr != "username" || source.lastQuery.node.value != "bob" {
		t.Fatalf("pushdown filter node = %+v", source.lastQuery.node)
	}
	if page.TotalResults != 42 || page.StartIndex != 3 || page.ItemsPerPage != 2 {
		t.Fatalf("page metadata = %+v", page)
	}
	if projected != 1 {
		t.Fatalf("projected = %d, want 1", projected)
	}
	obj, ok := page.Resources[0].(map[string]any)
	if !ok {
		t.Fatalf("resource type = %T", page.Resources[0])
	}
	if obj["userName"] != "bob" || obj["displayName"] != nil {
		t.Fatalf("projected resource = %v", obj)
	}
}

func TestListFallsBackWhenPushdownUnsupported(t *testing.T) {
	source := &pushdownTestSource{
		supported: false,
		resources: []any{
			testUser("u1", "alice", "Alice", true),
			testUser("u2", "bob", "Bob", true),
			testUser("u3", "carol", "Carol", true),
		},
	}
	page, err := NewLister(source).List(context.Background(), Criteria{
		Filter: `displayName co "a"`, StartIndex: 2, Count: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if source.pageCalls != 1 || source.allCalls != 1 {
		t.Fatalf("pageCalls=%d allCalls=%d, want 1/1", source.pageCalls, source.allCalls)
	}
	if ids := resourceIDs(t, page.Resources); !reflect.DeepEqual(ids, []string{"u3"}) {
		t.Fatalf("ids = %v, want [u3]", ids)
	}
	if page.TotalResults != 2 {
		t.Fatalf("total = %d, want 2", page.TotalResults)
	}
}

func TestListPropagatesPushdownErrorWithoutFallback(t *testing.T) {
	source := &pushdownTestSource{supported: true, pageErr: errors.New("db down")}
	_, err := NewLister(source).List(context.Background(), Criteria{StartIndex: 1, Count: 10})
	if err == nil || err.Error() != "db down" {
		t.Fatalf("err = %v, want db down", err)
	}
	if source.allCalls != 0 {
		t.Fatalf("pushdown error must not fall back to full scan, allCalls=%d", source.allCalls)
	}
}

func TestToServiceFilterPreservesTree(t *testing.T) {
	node, err := parseFilter(`userName eq "alice" and not (externalId pr)`)
	if err != nil {
		t.Fatal(err)
	}
	got := toServiceFilter(node)
	if got == nil || got.Logic != "and" || got.Left == nil || got.Right == nil {
		t.Fatalf("converted filter = %+v", got)
	}
	if got.Left.Attr != "username" || got.Left.Op != "eq" || got.Left.Value != "alice" {
		t.Fatalf("left = %+v", got.Left)
	}
	if got.Right.Logic != "not" || got.Right.Left == nil || got.Right.Left.Attr != "externalid" || got.Right.Left.Op != "pr" {
		t.Fatalf("right = %+v", got.Right)
	}
}
