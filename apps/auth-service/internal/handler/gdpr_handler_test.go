package handler_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/gdpr"
)

func gdprSession(t *testing.T, sessions *sso.MemoryStore, authTime time.Time) string {
	t.Helper()
	ctx := authn.WithContext(
		domain.WithCredentialVersion(context.Background(), 1),
		authn.NewContext("t1", "u1", 1, authTime.UTC(), authn.MethodPassword),
	)
	session, err := sessions.Create(ctx, "t1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return session.ID
}

func gdprFixture(t *testing.T) (*handler.OIDCRouter, *sso.MemoryStore, *gdpr.MemoryStore, string) {
	t.Helper()
	sessions := sso.NewMemoryStore()
	sessionID := gdprSession(t, sessions, time.Now().UTC())
	store := gdpr.NewMemoryStore()
	store.SetExport("t1", "u1", gdpr.ExportData{
		User: domain.User{ID: "u1", TenantID: "t1", Email: "user@example.com", PasswordHash: "SECRET_HASH"},
	})
	svc := gdpr.New(store, sessions)
	router := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{Sessions: sessions, GDPR: svc})
	return router, sessions, store, sessionID
}

func gdprRequest(method, path, sessionID string) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("X-Tenant-ID", "t1")
	if sessionID != "" {
		req.AddCookie(&http.Cookie{Name: "iam_sso", Value: sessionID})
	}
	return req
}

func TestDataExportRequiresSessionAndRedactsSecrets(t *testing.T) {
	router, _, _, sessionID := gdprFixture(t)

	unauthorized := httptest.NewRecorder()
	router.ServeHTTP(unauthorized, gdprRequest(http.MethodGet, "/api/v1/me/data-export", ""))
	if unauthorized.Code == http.StatusOK {
		t.Fatal("data export must require a trusted SSO session")
	}

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, gdprRequest(http.MethodGet, "/api/v1/me/data-export?format=json", sessionID))
	if rec.Code != http.StatusOK {
		t.Fatalf("export status = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "user@example.com") || strings.Contains(rec.Body.String(), "SECRET_HASH") {
		t.Fatalf("unexpected export body: %s", rec.Body.String())
	}
	if got := rec.Header().Get("Content-Disposition"); !strings.Contains(got, "iam-personal-data.json") {
		t.Fatalf("content disposition = %q", got)
	}
}

func TestDeletionRequestRequiresRecentAuth(t *testing.T) {
	router, sessions, store, _ := gdprFixture(t)
	staleID := gdprSession(t, sessions, time.Now().UTC().Add(-20*time.Minute))

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, gdprRequest(http.MethodPost, "/api/v1/me/deletion-request", staleID))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale deletion status = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "reauthentication_required") {
		t.Fatalf("stale deletion missing reauthentication_required: %s", rec.Body.String())
	}
	if _, err := sessions.Get(context.Background(), "t1", staleID); err != nil {
		t.Fatalf("stale deletion must not revoke session: %v", err)
	}
	requests, err := store.Due(context.Background(), time.Now().UTC().Add(365*24*time.Hour), 10)
	if err != nil || len(requests) != 0 {
		t.Fatalf("stale deletion recorded request: %v, %v", requests, err)
	}
}

func TestDeletionRequestRevokesSession(t *testing.T) {
	router, sessions, _, sessionID := gdprFixture(t)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, gdprRequest(http.MethodPost, "/api/v1/me/deletion-request", sessionID))
	if rec.Code != http.StatusOK {
		t.Fatalf("deletion request status = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "retain_until") {
		t.Fatalf("deletion response missing retention: %s", rec.Body.String())
	}
	if _, err := sessions.Get(context.Background(), "t1", sessionID); err == nil {
		t.Fatal("session must be revoked when deletion is requested")
	}
}
