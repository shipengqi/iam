package oidc

import (
	"context"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
)

// The production gate falls back to AUTH_RESOURCE_AUDIENCE (iam-admin by default)
// when Facts.Audience is empty, while clients registered through admin-apiserver
// only carry iam-userinfo. Every refresh decision must therefore carry the
// original grant's scope/resource/grant instead of relying on that fallback.
type refreshFactsChecker struct{}

func (refreshFactsChecker) Check(context.Context, string, string, int64) error { return nil }

type refreshFactsRevocations struct{}

func (refreshFactsRevocations) IsRevoked(context.Context, credentialgate.Claims) (bool, error) {
	return false, nil
}

type refreshFactsClient struct{ resources []string }

func (c refreshFactsClient) Check(grant, scope, resource string) error {
	if grant != "authorization_code" {
		return &credentialgateTestError{"unauthorized_client"}
	}
	for _, r := range c.resources {
		if r == resource {
			return nil
		}
	}
	return &credentialgateTestError{"invalid_target"}
}

type credentialgateTestError struct{ code string }

func (e *credentialgateTestError) Error() string { return e.code }

type refreshFactsClients struct{ c refreshFactsClient }

func (p refreshFactsClients) GetByClientID(context.Context, string, string) (credentialgate.Client, error) {
	return p.c, nil
}

func TestRefreshGrantFactsUseOriginalAudience(t *testing.T) {
	gate := credentialgate.New(refreshFactsChecker{}, refreshFactsClients{
		c: refreshFactsClient{resources: []string{UserinfoAudience}},
	}, refreshFactsRevocations{}, AdminAudience)

	rec := refreshRecord{
		TenantID: "t1", UserID: "u1", ClientID: "spa", SessionID: "s1", FamilyID: "f1",
		Scope: "openid profile", Resource: UserinfoAudience,
		CredentialVersion: 1, IssuedAt: time.Now().Unix(),
	}
	if err := gate.Check(context.Background(), credentialgate.OperationRefresh, refreshGrantFacts(rec)); err != nil {
		t.Fatalf("refresh facts must use the grant audience %q, got: %v", UserinfoAudience, err)
	}

	facts := RefreshFacts{
		TenantID: rec.TenantID, UserID: rec.UserID, ClientID: rec.ClientID,
		SessionID: rec.SessionID, FamilyID: rec.FamilyID,
		CredentialVersion: 1, Auth: AuthRequest{Scope: rec.Scope, Resource: rec.Resource},
	}
	if err := gate.Check(context.Background(), credentialgate.OperationRevalidate, refreshGateFacts(facts)); err != nil {
		t.Fatalf("revalidate facts must use the grant audience %q, got: %v", UserinfoAudience, err)
	}
}
