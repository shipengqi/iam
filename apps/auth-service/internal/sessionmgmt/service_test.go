package sessionmgmt_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/sessionmgmt"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type recordingRevocation struct {
	scopes []platformcred.Scope
	err    error
}

func (r *recordingRevocation) Revoke(_ context.Context, s platformcred.Scope) error {
	r.scopes = append(r.scopes, s)
	return r.err
}

func newService(t *testing.T) (*sessionmgmt.Service, *sso.MemoryStore, *recordingRevocation) {
	t.Helper()
	sessions := sso.NewMemoryStore()
	rev := &recordingRevocation{}
	svc, err := sessionmgmt.New(sessionmgmt.Deps{Sessions: sessions, Revocations: rev})
	if err != nil {
		t.Fatal(err)
	}
	return svc, sessions, rev
}

func TestNewRequiresDeps(t *testing.T) {
	if _, err := sessionmgmt.New(sessionmgmt.Deps{}); err == nil {
		t.Fatal("missing deps must fail at construction")
	}
}

// TestListMarksCurrentAndScopes 列表只返回本用户会话，并标记当前设备；IP/UA 是展示字段。
func TestListMarksCurrentAndScopes(t *testing.T) {
	svc, sessions, _ := newService(t)
	ctx := context.Background()
	s1, _ := sessions.Create(sso.WithDevice(ctx, sso.Device{IP: "1.2.3.4", UserAgent: "agent-a"}), "t1", "u1", time.Hour)
	sessions.Create(ctx, "t1", "u1", time.Hour)
	sessions.Create(ctx, "t1", "u2", time.Hour)
	sessions.Create(ctx, "t2", "u1", time.Hour)

	views, err := svc.List(ctx, "t1", "u1", s1.Handle)
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != 2 {
		t.Fatalf("views = %d, want 2", len(views))
	}
	current := 0
	for _, v := range views {
		if v.Current {
			current++
			if v.ID != s1.Handle || v.IP != "1.2.3.4" || v.UserAgent != "agent-a" {
				t.Fatalf("current view = %+v", v)
			}
		}
		// 列表 id 必须是公开句柄：Cookie 口令不能出现在这里。
		if v.ID == s1.ID {
			t.Fatalf("view leaked session token: %+v", v)
		}
		if v.ID == "" || v.ExpiresAt == "" {
			t.Fatalf("incomplete view = %+v", v)
		}
	}
	if current != 1 {
		t.Fatalf("current count = %d", current)
	}
}

// TestRevokeScopesToSession 撤销只构造 TargetSession，不做账号级代际递增。
func TestRevokeScopesToSession(t *testing.T) {
	svc, sessions, rev := newService(t)
	ctx := context.Background()
	sess, _ := sessions.Create(ctx, "t1", "u1", time.Hour)
	if err := svc.Revoke(ctx, "t1", "u1", sess.Handle); err != nil {
		t.Fatal(err)
	}
	if len(rev.scopes) != 1 || rev.scopes[0].Target != platformcred.TargetSession || rev.scopes[0].SessionID != sess.Handle || rev.scopes[0].UserID != "u1" {
		t.Fatalf("scopes = %+v", rev.scopes)
	}
}

// TestRevokeRejectsForeignSession 知道别人的 session ID 也不能跨用户/跨租户撤销。
func TestRevokeRejectsForeignSession(t *testing.T) {
	svc, sessions, rev := newService(t)
	ctx := context.Background()
	foreign, _ := sessions.Create(ctx, "t1", "u2", time.Hour)
	otherTenant, _ := sessions.Create(ctx, "t2", "u1", time.Hour)

	if err := svc.Revoke(ctx, "t1", "u1", foreign.Handle); !errors.Is(err, sessionmgmt.ErrNotFound) {
		t.Fatalf("revoke foreign = %v", err)
	}
	if err := svc.Revoke(ctx, "t1", "u1", otherTenant.Handle); !errors.Is(err, sessionmgmt.ErrNotFound) {
		t.Fatalf("revoke cross-tenant = %v", err)
	}
	if err := svc.Revoke(ctx, "t1", "u1", "never-existed"); !errors.Is(err, sessionmgmt.ErrNotFound) {
		t.Fatalf("revoke missing = %v", err)
	}
	if len(rev.scopes) != 0 {
		t.Fatalf("must not revoke anything: %+v", rev.scopes)
	}
}

// TestRevokeOthersKeepsCurrent 撤销其他设备保留当前会话，且不撤销当前用户之外的会话。
func TestRevokeOthersKeepsCurrent(t *testing.T) {
	svc, sessions, rev := newService(t)
	ctx := context.Background()
	current, _ := sessions.Create(ctx, "t1", "u1", time.Hour)
	other1, _ := sessions.Create(ctx, "t1", "u1", time.Hour)
	other2, _ := sessions.Create(ctx, "t1", "u1", time.Hour)
	sessions.Create(ctx, "t1", "u2", time.Hour)

	n, err := svc.RevokeOthers(ctx, "t1", "u1", current.Handle)
	if err != nil || n != 2 {
		t.Fatalf("revoke others = %d / %v", n, err)
	}
	if len(rev.scopes) != 2 {
		t.Fatalf("scopes = %+v", rev.scopes)
	}
	revoked := map[string]bool{}
	for _, s := range rev.scopes {
		revoked[s.SessionID] = true
	}
	if !revoked[other1.Handle] || !revoked[other2.Handle] {
		t.Fatalf("wrong revocations = %+v", revoked)
	}
	if _, err := sessions.Get(ctx, "t1", current.ID); err != nil {
		t.Fatalf("current session must survive: %v", err)
	}
}

// TestRevokeOthersRequiresValidCurrent 当前会话不存在或属于他人时拒绝，防止伪造 currentID 撤销全部设备。
func TestRevokeOthersRequiresValidCurrent(t *testing.T) {
	svc, sessions, rev := newService(t)
	ctx := context.Background()
	foreign, _ := sessions.Create(ctx, "t1", "u2", time.Hour)
	if _, err := svc.RevokeOthers(ctx, "t1", "u1", "never-existed"); !errors.Is(err, sessionmgmt.ErrNotFound) {
		t.Fatalf("invalid current = %v", err)
	}
	if _, err := svc.RevokeOthers(ctx, "t1", "u1", foreign.Handle); !errors.Is(err, sessionmgmt.ErrNotFound) {
		t.Fatalf("foreign current = %v", err)
	}
	if len(rev.scopes) != 0 {
		t.Fatalf("must not revoke: %+v", rev.scopes)
	}
}

// TestRevocationFailureIsFailClosed 撤销不可用返回 503，不返回成功。
func TestRevocationFailureIsFailClosed(t *testing.T) {
	sessions := sso.NewMemoryStore()
	rev := &recordingRevocation{err: errors.New("revocation store down")}
	svc, err := sessionmgmt.New(sessionmgmt.Deps{Sessions: sessions, Revocations: rev})
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := sessions.Create(context.Background(), "t1", "u1", time.Hour)
	err = svc.Revoke(context.Background(), "t1", "u1", sess.Handle)
	var api *response.APIError
	if !errors.As(err, &api) || api.Code != response.CodeStateUnavailable {
		t.Fatalf("revocation failure = %v, want 503 STATE_UNAVAILABLE", err)
	}
}

// TestRevokeRejectsCookieTokenAsHandle 撤销端点只接受公开句柄：把 iam_sso Cookie
// 的值当 id 提交必须 404。否则设备列表泄漏一次口令，就等于全部设备可被撤销。
func TestRevokeRejectsCookieTokenAsHandle(t *testing.T) {
	svc, sessions, rev := newService(t)
	ctx := context.Background()
	sess, _ := sessions.Create(ctx, "t1", "u1", time.Hour)

	if err := svc.Revoke(ctx, "t1", "u1", sess.ID); !errors.Is(err, sessionmgmt.ErrNotFound) {
		t.Fatalf("token as handle = %v, want ErrNotFound", err)
	}
	if _, err := svc.RevokeOthers(ctx, "t1", "u1", sess.ID); !errors.Is(err, sessionmgmt.ErrNotFound) {
		t.Fatalf("token as current handle = %v, want ErrNotFound", err)
	}
	if len(rev.scopes) != 0 {
		t.Fatalf("must not revoke anything: %+v", rev.scopes)
	}
	if _, err := sessions.Get(ctx, "t1", sess.ID); err != nil {
		t.Fatalf("session must survive: %v", err)
	}
}

// TestListValidation 缺身份参数返回 400，不读存储。
func TestListValidation(t *testing.T) {
	svc, _, _ := newService(t)
	if _, err := svc.List(context.Background(), "", "u1", ""); err == nil {
		t.Fatal("empty tenant must be rejected")
	}
}
