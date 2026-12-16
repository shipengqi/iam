package scim

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// ADMIN-25：filter 长度上限为 4 KiB，边界值可用、超长立即拒绝。
func TestParseFilterEnforcesMaxLength(t *testing.T) {
	prefix := `userName eq "`
	suffix := `"`
	body := strings.Repeat("a", maxFilterLength-len(prefix)-len(suffix))
	atLimit := prefix + body + suffix
	if len(atLimit) != maxFilterLength {
		t.Fatalf("fixture length = %d, want %d", len(atLimit), maxFilterLength)
	}
	if _, err := parseFilter(atLimit); err != nil {
		t.Fatalf("filter at %d bytes must be accepted: %v", maxFilterLength, err)
	}
	if _, err := parseFilter(atLimit + "a"); err == nil {
		t.Fatal("filter over max length must be rejected")
	}
}

// ADMIN-25：括号嵌套深度上限为 32，避免递归解析栈溢出。
func TestParseFilterEnforcesMaxParenDepth(t *testing.T) {
	nested := func(depth int) string {
		return strings.Repeat("(", depth) + `userName eq "alice"` + strings.Repeat(")", depth)
	}
	if _, err := parseFilter(nested(maxFilterDepth)); err != nil {
		t.Fatalf("paren depth %d must be accepted: %v", maxFilterDepth, err)
	}
	if _, err := parseFilter(nested(maxFilterDepth + 1)); err == nil {
		t.Fatal("paren depth over limit must be rejected")
	}
}

// ADMIN-25：一元 not 链同样受深度上限约束。
func TestParseFilterEnforcesMaxNotDepth(t *testing.T) {
	filter := func(depth int) string {
		return strings.Repeat("not ", depth) + `userName eq "alice"`
	}
	if _, err := parseFilter(filter(maxFilterDepth)); err != nil {
		t.Fatalf("not depth %d must be accepted: %v", maxFilterDepth, err)
	}
	if _, err := parseFilter(filter(maxFilterDepth + 1)); err == nil {
		t.Fatal("not depth over limit must be rejected")
	}
}

// 超限 filter 在扫描数据源之前就映射为 invalidFilter，不消耗查询资源。
func TestListRejectsOversizedFilterBeforeScan(t *testing.T) {
	source := &sliceSource{resources: []any{testUser("u1", "alice", "Alice", true)}}
	_, err := NewLister(source).List(context.Background(), Criteria{
		Filter:     `userName eq "` + strings.Repeat("a", maxFilterLength) + `"`,
		StartIndex: 1,
		Count:      10,
	})
	if err == nil {
		t.Fatal("oversized filter must be rejected")
	}
	var invalid *InvalidCriteria
	if !errors.As(err, &invalid) {
		t.Fatalf("error = %v, want *InvalidCriteria", err)
	}
	if source.calls != 0 {
		t.Fatalf("oversized filter must be rejected before scan, calls=%d", source.calls)
	}
}

func TestListRejectsDeepFilterBeforeScan(t *testing.T) {
	source := &sliceSource{resources: []any{testUser("u1", "alice", "Alice", true)}}
	filter := strings.Repeat("(", maxFilterDepth+1) + `userName eq "alice"` + strings.Repeat(")", maxFilterDepth+1)
	_, err := NewLister(source).List(context.Background(), Criteria{
		Filter:     filter,
		StartIndex: 1,
		Count:      10,
	})
	if err == nil {
		t.Fatal("deeply nested filter must be rejected")
	}
	var invalid *InvalidCriteria
	if !errors.As(err, &invalid) {
		t.Fatalf("error = %v, want *InvalidCriteria", err)
	}
	if source.calls != 0 {
		t.Fatalf("deeply nested filter must be rejected before scan, calls=%d", source.calls)
	}
}
