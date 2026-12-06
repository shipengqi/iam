package handler_test

import (
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/packages/go/platform/admincontract"
)

// TestRegisteredRoutesMatchContract keeps the gin adapter honest: every
// registered method/path must come from the declared contract and vice versa.
func TestRouterRejectsIncompleteDependencies(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("router must fail construction when a required module is missing")
		}
	}()
	deps := fullRouterDeps(nil, nil, nil, nil, nil)
	deps.MemberSvc = nil
	_ = handler.NewRouter(deps)
}

func TestRegisteredRoutesMatchContract(t *testing.T) {
	r := handler.NewRouter(fullRouterDeps(nil, nil, nil, nil, nil))
	registered := map[string]bool{}
	for _, route := range r.Engine().Routes() {
		registered[route.Method+" "+route.Path] = true
	}
	if len(registered) != len(admincontract.Routes) {
		t.Errorf("gin registered %d routes, contract declares %d", len(registered), len(admincontract.Routes))
	}
	for _, route := range admincontract.Routes {
		endpoint := string(route.Method) + " " + route.Path
		if !registered[endpoint] {
			t.Errorf("declared route %s (%s) is not registered in gin", route.ID, endpoint)
			continue
		}
		permission := route.Permission()
		if strings.HasPrefix(permission.Resource, "/") || permission.Action == "" {
			t.Errorf("%s: unstable semantic permission coordinates: %+v", route.ID, permission)
		}
	}
}
