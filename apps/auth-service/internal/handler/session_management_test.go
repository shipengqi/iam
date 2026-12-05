package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/accountrecovery"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	authcred "github.com/iam-platform/iam/apps/auth-service/internal/credentialrevocation"
	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// newSessionManagementRouter 用真实会话存储 + 撤销 seam 装配 OIDC 路由，
// 设备列表与撤销端点因此走完整链路（身份解析 → 深模块 → 撤销）。
func newSessionManagementRouter(t *testing.T) (http.Handler, *sso.MemoryStore) {
	t.Helper()
	users := newMemStore()
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(domain.DefaultTenantConfig(), "", 1))
	uc := testsupport.AuthUsecase(users, users, captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), adm)
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	recovery := accountrecovery.NewService(users, users, accountrecovery.NewMemoryStore(),
		ratelimit.NewNoop(), captcha.NewGate(captcha.NewMemoryStore()), &mail.NoopMailer{},
		adm, platformcred.New(platformcred.NewMemorySink(), nil, time.Hour), "http://localhost:5173")
	// 用与生产同构的 RedisSink：sid 撤销标记 + 会话删除两个步骤都真实执行，
	// 避免 MemorySink 的 DeleteSession no-op 让已撤销会话仍留在列表里。
	revocations := oidc.NewMemoryRevocationStore()
	credRevocation := platformcred.New(
		authcred.NewRedisSink(revocations, sessions), nil, time.Hour)
	return handler.NewOIDCRouterWithDeps(handler.OIDCRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{Admission: adm}), Auth: uc,
		Admission: adm, Limiter: ratelimit.NewNoop(), Sessions: sessions, SessionIss: issuer,
		Revocation:   credRevocation,
		Introspector: grpcserver.NewServer(nil, nil, nil, adm), Recovery: recovery,
	}), sessions
}

func sessionRequest(method, path, tenant, sessionID string) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("X-Tenant-ID", tenant)
	if sessionID != "" {
		req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sessionID})
	}
	return req
}

func listViews(t *testing.T, w *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	var env struct {
		Success bool `json:"success"`
		Data    struct {
			Sessions []map[string]any `json:"sessions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode: %v / %s", err, w.Body.String())
	}
	return env.Data.Sessions
}

// TestSessionsListRequiresValidSession 无会话不能读设备列表。
func TestSessionsListRequiresValidSession(t *testing.T) {
	router, _ := newSessionManagementRouter(t)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, sessionRequest(http.MethodGet, "/api/v1/sso/sessions", "t_1", ""))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list = %d / %s", w.Code, w.Body.String())
	}
}

// TestSessionsListAndRevoke 会话列表只显示本用户会话，撤销他人会话返回 404，撤销其他设备保留当前。
func TestSessionsListAndRevoke(t *testing.T) {
	router, sessions := newSessionManagementRouter(t)
	ctx := context.Background()
	current, _ := sessions.Create(sso.WithDevice(ctx, sso.Device{IP: "10.0.0.2", UserAgent: "current-agent"}), "t_1", "u1", time.Hour)
	other, _ := sessions.Create(ctx, "t_1", "u1", time.Hour)
	foreign, _ := sessions.Create(ctx, "t_1", "u2", time.Hour)

	// 列表只返回本用户会话，并标记当前设备。
	w := httptest.NewRecorder()
	router.ServeHTTP(w, sessionRequest(http.MethodGet, "/api/v1/sso/sessions", "t_1", current.ID))
	if w.Code != http.StatusOK {
		t.Fatalf("list = %d / %s", w.Code, w.Body.String())
	}
	views := listViews(t, w)
	if len(views) != 2 {
		t.Fatalf("views = %d, want 2", len(views))
	}
	currentCount := 0
	for _, v := range views {
		if v["current"] == true {
			currentCount++
			if v["ip"] != "10.0.0.2" || v["user_agent"] != "current-agent" {
				t.Fatalf("current view = %+v", v)
			}
		}
	}
	if currentCount != 1 {
		t.Fatalf("current count = %d", currentCount)
	}

	// 撤销他人会话必须 404，且不能影响真实会话。
	w = httptest.NewRecorder()
	router.ServeHTTP(w, sessionRequest(http.MethodDelete, "/api/v1/sso/sessions/"+foreign.ID, "t_1", current.ID))
	if w.Code != http.StatusNotFound {
		t.Fatalf("foreign revoke = %d / %s", w.Code, w.Body.String())
	}
	if _, err := sessions.Get(ctx, "t_1", foreign.ID); err != nil {
		t.Fatalf("foreign session must survive: %v", err)
	}

	// 撤销单个自己的其他会话。
	w = httptest.NewRecorder()
	router.ServeHTTP(w, sessionRequest(http.MethodDelete, "/api/v1/sso/sessions/"+other.ID, "t_1", current.ID))
	if w.Code != http.StatusOK {
		t.Fatalf("revoke other = %d / %s", w.Code, w.Body.String())
	}

	// 撤销其余设备保留当前会话。
	w = httptest.NewRecorder()
	router.ServeHTTP(w, sessionRequest(http.MethodPost, "/api/v1/sso/sessions/revoke-others", "t_1", current.ID))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"revoked":0`) {
		t.Fatalf("revoke others = %d / %s", w.Code, w.Body.String())
	}
	if _, err := sessions.Get(ctx, "t_1", current.ID); err != nil {
		t.Fatalf("current session must survive: %v", err)
	}
}

// TestSessionsEndpointsUseSessionIdentity 请求体/header 伪造 user_id 不改变身份来源。
func TestSessionsEndpointsUseSessionIdentity(t *testing.T) {
	router, sessions := newSessionManagementRouter(t)
	ctx := context.Background()
	sess, _ := sessions.Create(ctx, "t_1", "u1", time.Hour)
	foreign, _ := sessions.Create(ctx, "t_1", "u2", time.Hour)

	req := sessionRequest(http.MethodDelete, "/api/v1/sso/sessions/"+foreign.ID, "t_1", sess.ID)
	req.Header.Set("X-User-ID", "u2")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("spoofed X-User-ID must not authorize revoke: %d / %s", w.Code, w.Body.String())
	}
	var envelope response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &envelope)
	if envelope.Error.Code != response.CodeNotFound {
		t.Fatalf("error = %+v", envelope.Error)
	}
}
