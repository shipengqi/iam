package gdpr

import (
	"slices"
	"strings"
	"testing"
)

func TestPurgeStatementsCleanUserSCIMTokens(t *testing.T) {
	stmts := purgeStatements("t_001", "u_001")
	found := false
	for _, stmt := range stmts {
		sql := stmt[0].(string)
		args := stmt[1].([]any)
		if strings.Contains(sql, "DELETE FROM scim_tokens") {
			found = true
			if !strings.Contains(sql, "tenant_id = ?") || !strings.Contains(sql, "user_id = ?") {
				t.Fatalf("scim_tokens delete missing tenant/user filter: %s", sql)
			}
			if len(args) != 2 || args[0] != "t_001" || args[1] != "u_001" {
				t.Fatalf("unexpected args for scim_tokens delete: %v", args)
			}
		}
	}
	if !found {
		t.Fatal("purgeStatements must delete user's scim_tokens before hard-deleting users")
	}
}

func TestParseGrantScopesSpaceSeparated(t *testing.T) {
	got := parseGrantScopes("openid profile email")
	want := []string{"openid", "profile", "email"}
	if !slices.Equal(got, want) {
		t.Fatalf("parseGrantScopes = %v, want %v", got, want)
	}
	if got := parseGrantScopes("   "); len(got) != 0 {
		t.Fatalf("blank scopes should parse empty, got %v", got)
	}
}
