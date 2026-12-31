package handler_test

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"net/http"
	"testing"
	"time"
)

type suppliedLockouts struct {
	until    *time.Time
	err      error
	missing  bool
	calls    int
	tenantID string
	ids      []string
}

func (s *suppliedLockouts) Read(_ context.Context, tenantID string, ids []string) (map[string]*time.Time, error) {
	s.calls++
	s.tenantID = tenantID
	s.ids = append([]string(nil), ids...)
	out := map[string]*time.Time{}
	if s.missing {
		return out, nil
	}
	for _, id := range ids {
		out[id] = s.until
	}
	return out, s.err
}

func TestManagementReadsExposeAuthoritativeLockoutsAndFailClosed(t *testing.T) {
	repo := repository.NewMemoryUserRepository()
	orgs := repository.NewMemoryOrgRepository()
	until := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	reader := &suppliedLockouts{until: &until}
	svc := newUserSvcForTest(repo, orgs)
	user, err := svc.Create(domain.WithTenant(context.Background(), "t_1"), service.UserCreateInput{Email: "alice@example.com", Password: "Str0ng!Password"})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SetOrgs(domain.WithTenant(context.Background(), "t_1"), user.ID, []domain.UserOrg{{TenantID: "t_1", UserID: user.ID, OrgID: "org_a", IsPrimary: true}}); err != nil {
		t.Fatal(err)
	}
	deps := fullRouterDeps(nil, service.NewOrgService(orgs, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{}), svc, orgs, repo)
	deps.MemberSvc = service.NewMemberService(testsupport.NewMemberStore(repo), testsupport.TenantWideScope{}, reader)
	router := handler.NewRouter(deps)
	for _, path := range []string{"/api/v1/users", "/api/v1/users/" + user.ID, "/api/v1/users/export", "/api/v1/orgs/org_a/users", "/api/v1/orgs/org_a/users/export"} {
		reader.calls = 0
		w := doJSON(t, router, "GET", path, "", "t_1")
		if w.Code != http.StatusOK {
			t.Fatalf("read %s: %d %s", path, w.Code, w.Body.String())
		}
		if reader.calls != 1 || reader.tenantID != "t_1" || len(reader.ids) != 1 || reader.ids[0] != user.ID {
			t.Fatalf("%s: lockout read must use one batch in the target tenant: %+v", path, reader)
		}
		var result struct{ Data json.RawMessage }
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		var view map[string]any
		if path != "/api/v1/users/"+user.ID {
			var page struct {
				Items []map[string]any `json:"items"`
			}
			_ = json.Unmarshal(result.Data, &page)
			if len(page.Items) == 0 {
				t.Fatalf("empty views for %s: %s", path, w.Body.String())
			}
			view = page.Items[0]
		} else {
			_ = json.Unmarshal(result.Data, &view)
		}
		if view["locked_until"] != until.Format(time.RFC3339Nano) {
			t.Fatalf("%s: authoritative lock missing despite empty DB mirror: %v", path, view["locked_until"])
		}
		if _, ok := view["email_verified_at"]; !ok {
			t.Fatal("verification state omitted")
		}
		reader.err = errors.New("redis unavailable")
		w = doJSON(t, router, "GET", path, "", "t_1")
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("unknown lockout state must not appear unlocked: %d", w.Code)
		}
		reader.err = nil
		reader.missing = true
		w = doJSON(t, router, "GET", path, "", "t_1")
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s: incomplete lockout state must return 503: %d", path, w.Code)
		}
		reader.missing = false
		reader.until = nil
		w = doJSON(t, router, "GET", path, "", "t_1")
		if w.Code != http.StatusOK {
			t.Fatalf("%s: unlocked read: %d", path, w.Code)
		}
		view = extractMemberViewMap(t, path, w)
		if state, present := view["locked_until"]; !present || state != nil {
			t.Fatalf("%s: confirmed unlocked state must be explicit null: %v", path, view)
		}
		reader.until = &until
	}
}
