package handler

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/admincontract"
)

// TestDispatchMapMatchesContract turns a missing or stale handler mapping into
// a focused test failure. A zero-value Router is enough here: handlers() only
// binds method values and never dereferences service fields.
func TestDispatchMapMatchesContract(t *testing.T) {
	dispatch := (&Router{}).handlers()
	for _, route := range admincontract.Routes {
		if _, ok := dispatch[route.ID]; !ok {
			t.Errorf("declared route %s has no gin handler", route.ID)
			continue
		}
		delete(dispatch, route.ID)
	}
	for id := range dispatch {
		t.Errorf("handler %s has no declared route", id)
	}
}
