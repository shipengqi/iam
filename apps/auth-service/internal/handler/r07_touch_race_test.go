package handler_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
)

// touchFailingSessionStore 让 Touch 返回注入的错误，其余方法委托给内存实现。
// 用于验证 authorize 在 Get 成功后、Touch 失败时的并发撤销/故障语义（R07）。
type touchFailingSessionStore struct {
	*sso.MemoryStore
	touchErr error
	touches  int
}

func (s *touchFailingSessionStore) Touch(ctx context.Context, tenantID, sessionID string, ttl time.Duration) error {
	s.touches++
	if s.touchErr != nil {
		return s.touchErr
	}
	return s.MemoryStore.Touch(ctx, tenantID, sessionID, ttl)
}

func TestAuthorizeTouchConcurrentRevocationDoesNotIssueCode(t *testing.T) {
	adm := tenantadmission.NewStubAdmission()
	sessions := &touchFailingSessionStore{MemoryStore: sso.NewMemoryStore(), touchErr: sso.ErrNoSession}
	r, _, _ := newOIDCRouterWithAdmission(adm, func(o *testsupport.OIDCRouterOptions) {
		o.Sessions = sessions
		o.SessionIss = sessionissue.NewStub(sessions)
	})
	sess, err := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	verifier, _ := oidc.GenerateCodeVerifier()
	req := httptest.NewRequest("GET", "/oauth2/authorize?"+pushAuthorize(t, r, "", authorizeQuery(verifier), "").Encode(), nil)
	req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body = %s", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "error=login_required") || strings.Contains(loc, "code=") {
		t.Fatalf("concurrent revocation must not issue a code, location = %q", loc)
	}
	if sessions.touches != 1 {
		t.Fatalf("session touches = %d, want 1", sessions.touches)
	}
}

func TestAuthorizeTouchStoreFailureFailsClosed(t *testing.T) {
	adm := tenantadmission.NewStubAdmission()
	sessions := &touchFailingSessionStore{
		MemoryStore: sso.NewMemoryStore(),
		touchErr:    errors.New("redis: connection refused"),
	}
	r, _, _ := newOIDCRouterWithAdmission(adm, func(o *testsupport.OIDCRouterOptions) {
		o.Sessions = sessions
		o.SessionIss = sessionissue.NewStub(sessions)
	})
	sess, err := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	verifier, _ := oidc.GenerateCodeVerifier()
	req := httptest.NewRequest("GET", "/oauth2/authorize?"+pushAuthorize(t, r, "", authorizeQuery(verifier), "").Encode(), nil)
	req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body = %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); loc != "" {
		t.Fatalf("touch store failure must not redirect, got %q", loc)
	}
	var env struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error envelope: %v (body = %s)", err, w.Body.String())
	}
	if env.Error != "temporarily_unavailable" {
		t.Fatalf("error = %q, want temporarily_unavailable; body = %s", env.Error, w.Body.String())
	}
}
