package handler_test

import (
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"context"
	"encoding/json"
	"errors"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"net/http"
	"testing"
	"time"
)

type suppliedLockouts struct {
	until *time.Time
	err   error
}

func (s *suppliedLockouts) Read(_ context.Context, _ string, ids []string) (map[string]*time.Time, error) {
	out := map[string]*time.Time{}
	for _, id := range ids {
		out[id] = s.until
	}
	return out, s.err
}

func TestManagementReadsExposeAuthoritativeLockoutsAndFailClosed(t *testing.T) {
	repo := repository.NewMemoryUserRepository()
	orgs := repository.NewMemoryOrgRepository()
	until := time.Now().Add(time.Hour).UTC()
	reader := &suppliedLockouts{until: &until}
	svc := newUserSvcForTest(repo, orgs, func(deps *service.UserServiceDeps) { deps.LockoutReader = reader })
	user, err := svc.Create(domain.WithTenant(context.Background(), "t_1"), service.UserCreateInput{Email: "alice@example.com", Password: "Str0ng!Password"})
	if err != nil {
		t.Fatal(err)
	}
	router := handler.NewRouter(fullRouterDeps(nil, service.NewOrgService(orgs, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{}), svc, orgs, repo))
	for _, path := range []string{"/api/v1/users", "/api/v1/users/" + user.ID} {
		w := doJSON(t, router, "GET", path, "", "t_1")
		if w.Code != http.StatusOK {
			t.Fatalf("read %s: %d %s", path, w.Code, w.Body.String())
		}
		var result struct{ Data json.RawMessage }
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		var view map[string]any
		if path == "/api/v1/users" {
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
		if view["locked_until"] == nil {
			t.Fatal("authoritative lock missing despite empty DB mirror")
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
	}
}
