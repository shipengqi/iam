package repository

import (
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
)

// TestCSVCellNeutralizesFormulaPrefix 锁定 ADMIN-24：攻击者可控字段以
// = + - @ \t \r 开头时必须先加单引号，再按 CSV 规则加引号。
func TestCSVCellNeutralizesFormulaPrefix(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "equals", in: "=cmd|'/C calc'!A0", want: "'=cmd|'/C calc'!A0"},
		{name: "plus", in: "+1+1", want: "'+1+1"},
		{name: "minus", in: "-2+3", want: "'-2+3"},
		{name: "at", in: "@SUM(A1:A2)", want: "'@SUM(A1:A2)"},
		{name: "leading tab", in: "\t=1+1", want: "'\t=1+1"},
		{name: "leading cr", in: "\r=1+1", want: "\"'\r=1+1\""},
		{name: "formula with comma and quotes", in: `=HYPERLINK("http://x","y")`,
			want: `"'=HYPERLINK(""http://x"",""y"")"`},
		{name: "comma quoted", in: "a,b", want: `"a,b"`},
		{name: "quote escaped", in: `a"b`, want: `"a""b"`},
		{name: "newline quoted", in: "a\nb", want: "\"a\nb\""},
		{name: "plain", in: "hello", want: "hello"},
		{name: "empty", in: "", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := csvCell(tc.in); got != tc.want {
				t.Fatalf("csvCell(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestAuditCSVNeutralizesAttackerControlledFields 通过真实 CSV 解析确认导出结果
// 既结构合法，也不会留下以公式字符开头的单元格。
func TestAuditCSVNeutralizesAttackerControlledFields(t *testing.T) {
	row := domain.AuditLog{
		ID: 1, Sequence: 2, EventID: "e1", ActorID: "u1", ActorType: "user",
		Action: "login", Target: "@SUM(1,1)", IP: "1.2.3.4",
		UserAgent: "=cmd|' /C calc'!A0", CreatedAt: time.Unix(0, 0).UTC(), Hash: "h",
	}
	out := AuditCSV([]domain.AuditLog{row})
	records, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("CSV is not parseable: %v\n%s", err, out)
	}
	if len(records) != 2 {
		t.Fatalf("CSV rows = %d, want 2", len(records))
	}
	target := records[1][6]
	userAgent := records[1][8]
	if target != "'@SUM(1,1)" {
		t.Fatalf("target cell = %q, want neutralized", target)
	}
	if userAgent != "'=cmd|' /C calc'!A0" {
		t.Fatalf("user_agent cell = %q, want neutralized", userAgent)
	}
	for _, field := range records[1] {
		if field != "" && strings.ContainsRune("=+-@\t\r", rune(field[0])) {
			t.Fatalf("cell still starts with formula character: %q", field)
		}
	}
}
