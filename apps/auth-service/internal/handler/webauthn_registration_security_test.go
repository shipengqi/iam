package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func postWebAuthnRegister(t *testing.T, router *handler.WebAuthnRouter, path string, body []byte, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Tenant-ID", "t1")
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "iam_sso", Value: cookie})
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func beginWebAuthnRegistration(t *testing.T, router *handler.WebAuthnRouter, cookie string) (string, string) {
	t.Helper()
	w := postWebAuthnRegister(t, router, "/api/v1/webauthn/register/begin", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("register begin: status=%d body=%s", w.Code, w.Body.String())
	}
	data := decodeEnvelope(t, w.Body.Bytes())
	var ceremonyID string
	if err := json.Unmarshal(data["session_id"], &ceremonyID); err != nil || ceremonyID == "" {
		t.Fatalf("missing ceremony session: %s", w.Body.String())
	}
	var creation struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(data["options"], &creation); err != nil || creation.Challenge == "" {
		t.Fatalf("missing creation challenge: %s err=%v", w.Body.String(), err)
	}
	return ceremonyID, creation.Challenge
}

// 自助注册必须同时满足近期认证、用户预算与同事务审计；过期认证和审计失败
// 都不能留下新的凭据或审计缺失的认证器。
func TestWebAuthnSelfServiceRegistrationRequiresRecentAuthAndAtomicAudit(t *testing.T) {
	env := newWaRotationEnv(t)
	va := newSharedPolicyAuthenticator(t)

	staleCtx := domain.WithCredentialVersion(
		authn.WithContext(context.Background(),
			authn.NewContext("t1", "u1", 1, time.Now().UTC().Add(-20*time.Minute), authn.MethodPassword)), 1)
	stale, err := env.store.Create(staleCtx, "t1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// 1) 过期认证的 begin 直接 401，不创建仪式。
	w := postWebAuthnRegister(t, env.router, "/api/v1/webauthn/register/begin", nil, stale.ID)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "reauthentication_required") {
		t.Fatalf("stale begin: status=%d body=%s", w.Code, w.Body.String())
	}

	// 2) 新鲜会话可 begin；但同一 ceremony 用过期的另一会话 finish 仍被拒绝。
	ceremonyID, challenge := beginWebAuthnRegistration(t, env.router, env.session.ID)
	finishBody, err := json.Marshal(map[string]any{
		"session_id": ceremonyID,
		"credential": json.RawMessage(va.registrationResponse(challenge)),
	})
	if err != nil {
		t.Fatal(err)
	}
	w = postWebAuthnRegister(t, env.router, "/api/v1/webauthn/register/finish", finishBody, stale.ID)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "reauthentication_required") {
		t.Fatalf("stale finish: status=%d body=%s", w.Code, w.Body.String())
	}
	if creds, _ := env.creds.List(context.Background(), "t1", "u1"); len(creds) != 0 {
		t.Fatalf("stale finish wrote credential: %d", len(creds))
	}

	// 3) 审计写入失败：返回 503，凭据与审计都不提交。
	env.tx.FailAudit = response.NewAPIError(response.CodeStateUnavailable, "audit write failed", nil)
	w = postWebAuthnRegister(t, env.router, "/api/v1/webauthn/register/finish", finishBody, env.session.ID)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("audit failure finish: status=%d body=%s", w.Code, w.Body.String())
	}
	if creds, _ := env.creds.List(context.Background(), "t1", "u1"); len(creds) != 0 {
		t.Fatalf("audit failure wrote credential: %d", len(creds))
	}
	if len(env.tx.Events) != 0 {
		t.Fatalf("audit failure emitted event: %+v", env.tx.Events)
	}
	env.tx.FailAudit = nil

	// 4) 正常注册：凭据写入、审计事实与代际递增同事务，响应轮换会话。
	w = postWebAuthnRegister(t, env.router, "/api/v1/webauthn/register/finish", finishBody, env.session.ID)
	if w.Code != http.StatusOK {
		t.Fatalf("register finish: status=%d body=%s", w.Code, w.Body.String())
	}
	rotated := sessionCookie(t, w, env.session.ID)
	assertSessionGeneration(t, env.store, rotated, 2)
	if creds, _ := env.creds.List(context.Background(), "t1", "u1"); len(creds) != 1 {
		t.Fatalf("registered credentials = %d, want 1", len(creds))
	}
	if len(env.tx.Events) != 1 || env.tx.Events[0].Action != "webauthn.credential_registered" {
		t.Fatalf("audit events = %+v, want webauthn.credential_registered", env.tx.Events)
	}
}

// 同一个 ceremony 的并发 finish 只能成功一次；其余请求被一次性消费或会话轮换拒绝。
func TestWebAuthnRegistrationConcurrentReplaySucceedsOnce(t *testing.T) {
	env := newWaRotationEnv(t)
	va := newSharedPolicyAuthenticator(t)
	ceremonyID, challenge := beginWebAuthnRegistration(t, env.router, env.session.ID)
	finishBody, err := json.Marshal(map[string]any{
		"session_id": ceremonyID,
		"credential": json.RawMessage(va.registrationResponse(challenge)),
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			w := postWebAuthnRegister(t, env.router, "/api/v1/webauthn/register/finish", finishBody, env.session.ID)
			codes[i] = w.Code
		}(i)
	}
	wg.Wait()

	successes := 0
	for _, code := range codes {
		if code == http.StatusOK {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent finish statuses = %v, want exactly one 200", codes)
	}
	if creds, _ := env.creds.List(context.Background(), "t1", "u1"); len(creds) != 1 {
		t.Fatalf("registered credentials = %d, want 1", len(creds))
	}
	if len(env.tx.Events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(env.tx.Events))
	}
}
