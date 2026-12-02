package authapp

import (
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
)

// The graph is now assembled through constructors. These tests assert the
// constructor interface itself: production cannot omit the dependencies that
// used to be set later and silently degrade at request time.
func TestProductionConstructorsRejectIncompleteDependencies(t *testing.T) {
	cases := []struct {
		name string
		run  func()
	}{
		{"auth usecase without MFA challenge store", func() { usecase.New(usecase.Deps{}) }},
		{"login module without challenge store or issuer", func() { handler.NewRouterWithDeps(handler.RouterDeps{}) }},
		{"OIDC module without session issuer", func() { handler.NewOIDCRouterWithDeps(handler.OIDCRouterDeps{}) }},
		{"authoritative gRPC module without credential bumper", func() { grpcserver.NewServerWithDeps(grpcserver.ServerDeps{}) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("constructor accepted incomplete dependencies")
				}
			}()
			tc.run()
		})
	}
}
