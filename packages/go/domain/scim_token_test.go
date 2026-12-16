package domain

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// SCIMToken.TokenHash 只用于鉴权查询，不得随 JSON 响应暴露（ADMIN-27）。
func TestSCIMTokenJSONOmitsTokenHash(t *testing.T) {
	raw, err := json.Marshal(SCIMToken{
		ID: "scimt_1", TenantID: "t_test", Name: "ci",
		Prefix: "abcd1234", TokenHash: "secret-token-hash", CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "secret-token-hash") || strings.Contains(string(raw), "token_hash") {
		t.Fatalf("token hash leaked in JSON: %s", raw)
	}
}
