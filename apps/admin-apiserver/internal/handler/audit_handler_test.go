package handler_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// TestAuditRoutesRejectMalformedQueryParams 锁定 ADMIN-28：非法 from/to/limit/cursor
// 必须在 handler 层返回 400，不再被静默忽略或回退默认值。
func TestAuditRoutesRejectMalformedQueryParams(t *testing.T) {
	auditSvc, err := service.NewAuditService(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	deps := fullRouterDeps(nil, nil, nil, nil, nil)
	deps.AuditSvc = auditSvc
	router := handler.NewRouter(deps)

	cases := []struct {
		name  string
		path  string
		field string
	}{
		{name: "invalid from", path: "/api/v1/audit-logs?from=yesterday", field: "from"},
		{name: "invalid to", path: "/api/v1/audit-logs/export?to=2026-13-99", field: "to"},
		{name: "non-integer limit", path: "/api/v1/audit-logs?limit=abc", field: "limit"},
		{name: "zero limit", path: "/api/v1/audit-logs?limit=0", field: "limit"},
		{name: "limit above max", path: "/api/v1/audit-logs?limit=501", field: "limit"},
		{name: "non-integer cursor", path: "/api/v1/audit-logs?cursor=abc", field: "cursor"},
		{name: "negative cursor", path: "/api/v1/audit-logs/export?cursor=-1", field: "cursor"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := doJSON(t, router, http.MethodGet, tc.path, "", "t1")
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400, body = %s", w.Code, w.Body.String())
			}
			var env struct {
				Error struct {
					Code    string            `json:"code"`
					Message string            `json:"message"`
					Details map[string]string `json:"details"`
				} `json:"error"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
				t.Fatalf("decode body: %v (%s)", err, w.Body.String())
			}
			if env.Error.Code != response.CodeValidation {
				t.Fatalf("code = %q, want %q", env.Error.Code, response.CodeValidation)
			}
			if _, ok := env.Error.Details[tc.field]; !ok {
				t.Fatalf("details missing field %q: %+v", tc.field, env.Error.Details)
			}
		})
	}

	// 合法参数不应被解析层拒绝（此测试未注入仓储，因此到达服务层后返回 503）。
	valid := doJSON(t, router, http.MethodGet,
		"/api/v1/audit-logs?from=2026-01-01T00:00:00Z&to=2026-01-02T00:00:00Z&limit=10&cursor=5", "", "t1")
	if valid.Code == http.StatusBadRequest {
		t.Fatalf("valid audit query was rejected: %s", valid.Body.String())
	}
}
