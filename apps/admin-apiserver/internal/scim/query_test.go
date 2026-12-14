package scim

import (
	"context"
	"fmt"
	"reflect"
	"testing"
)

// sliceSource 是查询 module 的测试数据源，直接提供已构造的资源并记录扫描次数。
type sliceSource struct {
	resources []any
	calls     int
}

func (s *sliceSource) All(context.Context) ([]any, error) {
	s.calls++
	return s.resources, nil
}

func testUser(id, userName, display string, active bool) scimUser {
	return scimUser{
		Schemas:     []string{userSchema},
		ID:          id,
		UserName:    userName,
		DisplayName: display,
		Active:      active,
		Emails:      []valueItem{{Value: userName + "@example.com", Type: "work"}},
		Meta:        meta{ResourceType: "User", Version: `"1"`},
	}
}

func resourceIDs(t *testing.T, resources []any) []string {
	t.Helper()
	ids := make([]string, 0, len(resources))
	for _, resource := range resources {
		obj, ok := resource.(map[string]any)
		if !ok {
			t.Fatalf("resource = %T, want projected map", resource)
		}
		id, _ := obj["id"].(string)
		ids = append(ids, id)
	}
	return ids
}

// TestListCriteriaToPage 用一张表守护 criteria → page 的全部查询语义：
// 过滤、排序、投影、分页与真实 total 都由同一个 List 接口给出。
func TestListCriteriaToPage(t *testing.T) {
	resources := []any{
		testUser("u1", "alice", "Alice Chen", true),
		testUser("u2", "bob", "Bob Wu", false),
		testUser("u3", "carol", "Carol Zhang", true),
	}
	tests := []struct {
		name      string
		criteria  Criteria
		wantIDs   []string
		wantTotal int
		wantStart int
		wantCount int
		wantErr   bool
	}{
		{
			name:     "unfiltered first page keeps insertion order",
			criteria: Criteria{StartIndex: 1, Count: 2},
			wantIDs:  []string{"u1", "u2"}, wantTotal: 3, wantStart: 1, wantCount: 2,
		},
		{
			name:     "filter narrows both page and total",
			criteria: Criteria{Filter: `active eq true`, StartIndex: 1, Count: 10},
			wantIDs:  []string{"u1", "u3"}, wantTotal: 2, wantStart: 1, wantCount: 10,
		},
		{
			name:     "multi-value attribute filter",
			criteria: Criteria{Filter: `emails.value eq "bob@example.com"`, StartIndex: 1, Count: 10},
			wantIDs:  []string{"u2"}, wantTotal: 1, wantStart: 1, wantCount: 10,
		},
		{
			name:     "sort descending then slice second page",
			criteria: Criteria{SortBy: "userName", SortOrder: "desc", StartIndex: 2, Count: 1},
			wantIDs:  []string{"u2"}, wantTotal: 3, wantStart: 2, wantCount: 1,
		},
		{
			name:     "start beyond the end returns empty with real total",
			criteria: Criteria{StartIndex: 99, Count: 10},
			wantIDs:  []string{}, wantTotal: 3, wantStart: 99, wantCount: 10,
		},
		{
			name:     "unsupported filter operator rejected before scan",
			criteria: Criteria{Filter: `userName gte "a"`, StartIndex: 1, Count: 10},
			wantErr:  true,
		},
		{
			name:     "unsupported sortBy rejected before scan",
			criteria: Criteria{SortBy: "bogus", StartIndex: 1, Count: 10},
			wantErr:  true,
		},
		{
			name:     "attributes and excludedAttributes are exclusive",
			criteria: Criteria{Attributes: []string{"userName"}, ExcludedAttributes: []string{"emails"}, StartIndex: 1, Count: 10},
			wantErr:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := &sliceSource{resources: resources}
			page, err := NewLister(source).List(context.Background(), tt.criteria)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected invalid criteria error")
				}
				if source.calls != 0 {
					t.Fatalf("invalid criteria must be rejected before scan, calls=%d", source.calls)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if source.calls != 1 {
				t.Fatalf("source scanned %d times, want 1", source.calls)
			}
			if page.TotalResults != tt.wantTotal {
				t.Fatalf("totalResults = %d, want %d", page.TotalResults, tt.wantTotal)
			}
			if page.StartIndex != tt.wantStart || page.ItemsPerPage != tt.wantCount {
				t.Fatalf("startIndex/itemsPerPage = %d/%d, want %d/%d", page.StartIndex, page.ItemsPerPage, tt.wantStart, tt.wantCount)
			}
			if ids := resourceIDs(t, page.Resources); !reflect.DeepEqual(ids, tt.wantIDs) {
				t.Fatalf("ids = %v, want %v", ids, tt.wantIDs)
			}
		})
	}
}

// TestListPromotesAlwaysReturnedAttrs 守护投影规则：被请求的子集之外属性裁掉，
// 但 schemas/id/externalId/meta 始终保留。
func TestListPromotesAlwaysReturnedAttrs(t *testing.T) {
	resources := []any{testUser("u1", "alice", "Alice", true)}
	page, err := NewLister(&sliceSource{resources: resources}).List(context.Background(),
		Criteria{Attributes: []string{"userName"}, StartIndex: 1, Count: 10})
	if err != nil {
		t.Fatal(err)
	}
	obj, ok := page.Resources[0].(map[string]any)
	if !ok {
		t.Fatalf("resource = %T", page.Resources[0])
	}
	for _, key := range []string{"schemas", "id", "meta", "userName"} {
		if _, found := obj[key]; !found {
			t.Fatalf("missing always/requested attr %q in %v", key, obj)
		}
	}
	if _, found := obj["emails"]; found {
		t.Fatalf("emails should be projected out: %v", obj)
	}
}

// TestListBeyondOldScanCapReturnsRealTotal 守护 total 语义：集合规模远超过去的
// 10000 行扫描上限时，落在尾部的 filter 仍能返回真实总数，而不是被前缀截断成 0。
func TestListBeyondOldScanCapReturnsRealTotal(t *testing.T) {
	const total = 10050
	resources := make([]any, 0, total)
	for i := 0; i < total; i++ {
		resources = append(resources,
			testUser(fmt.Sprintf("u%05d", i), fmt.Sprintf("user%05d@example.com", i), "Bulk User", true))
	}
	tail := fmt.Sprintf("user%05d@example.com", total-1)
	page, err := NewLister(&sliceSource{resources: resources}).List(context.Background(), Criteria{
		Filter:     fmt.Sprintf(`userName eq "%s"`, tail),
		StartIndex: 1,
		Count:      10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if page.TotalResults != 1 {
		t.Fatalf("totalResults = %d, want 1", page.TotalResults)
	}
	if ids := resourceIDs(t, page.Resources); !reflect.DeepEqual(ids, []string{fmt.Sprintf("u%05d", total-1)}) {
		t.Fatalf("ids = %v, want tail user", ids)
	}
}

// TestListTotalIgnoresDeclaredMaxResults 锁定 filter.maxResults=200 的语义：
// 它只约束单页 count，不截断 totalResults（全集匹配数）。
func TestListProjectsOnlyRequestedPage(t *testing.T) {
	resources := make([]any, 0, 100)
	for i := 0; i < 100; i++ {
		resources = append(resources, testUser(fmt.Sprintf("u%03d", i), fmt.Sprintf("user%03d", i), "Bulk", true))
	}
	var projected int
	lister := &queryLister{source: &sliceSource{resources: resources}, projectCount: &projected}
	page, err := lister.List(context.Background(), Criteria{StartIndex: 31, Count: 5})
	if err != nil {
		t.Fatal(err)
	}
	if projected != 5 {
		t.Fatalf("projected %d resources, want only the 5-page slice", projected)
	}
	if page.TotalResults != len(resources) {
		t.Fatalf("totalResults = %d, want %d", page.TotalResults, len(resources))
	}
	if ids := resourceIDs(t, page.Resources); !reflect.DeepEqual(ids, []string{"u030", "u031", "u032", "u033", "u034"}) {
		t.Fatalf("ids = %v, want the requested page", ids)
	}
}

func TestListTotalIgnoresDeclaredMaxResults(t *testing.T) {
	const matches = 250
	resources := make([]any, 0, matches)
	for i := 0; i < matches; i++ {
		resources = append(resources, testUser(fmt.Sprintf("u%03d", i), fmt.Sprintf("u%03d@example.com", i), "Bulk", true))
	}
	page, err := NewLister(&sliceSource{resources: resources}).List(context.Background(), Criteria{
		Filter:     `active eq true`,
		StartIndex: 1,
		Count:      200,
	})
	if err != nil {
		t.Fatal(err)
	}
	if page.TotalResults != matches {
		t.Fatalf("totalResults = %d, want %d", page.TotalResults, matches)
	}
	if len(page.Resources) != 200 {
		t.Fatalf("page size = %d, want 200", len(page.Resources))
	}
}
