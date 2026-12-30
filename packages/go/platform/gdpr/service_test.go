package gdpr_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/gdpr"
)

type revoker struct {
	err   error
	calls int
}

func (r *revoker) DeleteUserSessions(context.Context, string, string) error {
	r.calls++
	return r.err
}

func testService(t *testing.T, now time.Time) (*gdpr.Service, *gdpr.MemoryStore, *revoker) {
	t.Helper()
	store := gdpr.NewMemoryStore()
	store.SetExport("t1", "u1", gdpr.ExportData{
		User: domain.User{ID: "u1", TenantID: "t1", Email: "user@example.com", Phone: "13800000000",
			DisplayName: "张三", PasswordHash: "SECRET_HASH_NEVER_EXPORT"},
		Authenticators: []gdpr.AuthenticatorView{{Kind: "totp", Status: "active"}},
		Audit: []gdpr.AuditView{{
			ID: "evt_1", Action: "login", Outcome: "success", IP: "203.0.113.42", UserAgent: "Mozilla/5.0 secret-build",
			OccurredAt: now,
		}},
	})
	sessions := &revoker{}
	return gdpr.NewWithConfig(store, sessions, 48*time.Hour, func() time.Time { return now }), store, sessions
}

func TestExportJSONRedactsAndOmitsCredentials(t *testing.T) {
	now := time.Now().UTC()
	svc, _, _ := testService(t, now)
	body, contentType, err := svc.Export(context.Background(), "t1", "u1", "json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(contentType, "application/json") {
		t.Fatalf("content type = %q", contentType)
	}
	if bytes.Contains(body, []byte("SECRET_HASH_NEVER_EXPORT")) {
		t.Fatal("password hash leaked into export")
	}
	if !bytes.Contains(body, []byte("203.0.113.0")) || bytes.Contains(body, []byte("203.0.113.42")) {
		t.Fatalf("IP not redacted: %s", body)
	}
	if bytes.Contains(body, []byte("Mozilla/5.0 secret-build")) || !bytes.Contains(body, []byte("sha256:")) {
		t.Fatalf("UA not fingerprinted: %s", body)
	}
	if !bytes.Contains(body, []byte("\"kind\": \"totp\"")) {
		t.Fatalf("authenticator view missing: %s", body)
	}
}

// CORE-26 回归：压缩 IPv6 审计地址在导出视图中也必须脱敏，不能泄露主机位。
func TestExportRedactsCompressedIPv6AuditAddress(t *testing.T) {
	now := time.Now().UTC()
	store := gdpr.NewMemoryStore()
	store.SetExport("t1", "u1", gdpr.ExportData{
		User: domain.User{ID: "u1", TenantID: "t1", Email: "user@example.com"},
		Audit: []gdpr.AuditView{{
			ID: "evt_6", Action: "login", Outcome: "success",
			IP: "2001:db8::1", UserAgent: "ua", OccurredAt: now,
		}},
	})
	svc := gdpr.NewWithConfig(store, &revoker{}, 48*time.Hour, func() time.Time { return now })
	body, _, err := svc.Export(context.Background(), "t1", "u1", "json")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte("2001:db8::1")) {
		t.Fatalf("compressed IPv6 host bits leaked: %s", body)
	}
	if !bytes.Contains(body, []byte(`"2001:db8::"`)) {
		t.Fatalf("IPv6 /64 prefix missing: %s", body)
	}
}

func TestExportCSVAndUnsupportedFormat(t *testing.T) {
	now := time.Now().UTC()
	svc, _, _ := testService(t, now)
	body, contentType, err := svc.Export(context.Background(), "t1", "u1", "csv")
	if err != nil || !strings.Contains(contentType, "text/csv") || !bytes.Contains(body, []byte("user@example.com")) {
		t.Fatalf("csv export = %s, %q, %v", body, contentType, err)
	}
	if _, _, err := svc.Export(context.Background(), "t1", "u1", "xml"); err == nil {
		t.Fatal("unsupported format accepted")
	}
}

func TestDeletionRetentionAndPurge(t *testing.T) {
	now := time.Now().UTC()
	svc, store, sessions := testService(t, now)
	ctx := context.Background()
	retainUntil, err := svc.RequestDeletion(ctx, "t1", "u1", gdpr.RequestMeta{IP: "203.0.113.42", UserAgent: "ua"})
	if err != nil {
		t.Fatal(err)
	}
	if !retainUntil.Equal(now.Add(48 * time.Hour)) {
		t.Fatalf("retain until = %s", retainUntil)
	}
	if sessions.calls != 1 {
		t.Fatalf("session cleanup calls = %d", sessions.calls)
	}
	if count, err := svc.PurgeDue(ctx, 10); err != nil || count != 0 {
		t.Fatalf("early purge = %d, %v", count, err)
	}
	laterSvc := gdpr.NewWithConfig(store, sessions, 48*time.Hour, func() time.Time { return now.Add(49 * time.Hour) })
	if count, err := laterSvc.PurgeDue(ctx, 10); err != nil || count != 1 {
		t.Fatalf("due purge = %d, %v", count, err)
	}
	if count, err := laterSvc.PurgeDue(ctx, 10); err != nil || count != 0 {
		t.Fatalf("second purge must be idempotent: %d, %v", count, err)
	}
}

// 提交前失败必须整体回滚：store 事务失败时不清理会话、不留下删除请求。
func TestDeletionStoreFailureKeepsSessionAndRecordsNothing(t *testing.T) {
	now := time.Now().UTC()
	store := &failingDeletionStore{MemoryStore: gdpr.NewMemoryStore(), err: errors.New("db unavailable")}
	sessions := &revoker{}
	svc := gdpr.NewWithConfig(store, sessions, 48*time.Hour, func() time.Time { return now })
	if _, err := svc.RequestDeletion(context.Background(), "t1", "u1", gdpr.RequestMeta{}); err == nil {
		t.Fatal("store failure must fail the deletion request")
	}
	if sessions.calls != 0 {
		t.Fatalf("session cleanup called before commit: %d", sessions.calls)
	}
	requests, err := store.Due(context.Background(), now.Add(100*time.Hour), 10)
	if err != nil || len(requests) != 0 {
		t.Fatalf("deletion request recorded after store failure: %v, %v", requests, err)
	}
}

// Redis 会话清理是提交后的可恢复步骤：清理失败不能让已提交的删除返回错误，
// 否则用户既拿不到成功结果又无法凭原会话重试。
func TestSessionCleanupFailureAfterCommitDoesNotRollBackDeletion(t *testing.T) {
	now := time.Now().UTC()
	store := gdpr.NewMemoryStore()
	sessions := &revoker{err: errors.New("redis unavailable")}
	svc := gdpr.NewWithConfig(store, sessions, 48*time.Hour, func() time.Time { return now })
	retainUntil, err := svc.RequestDeletion(context.Background(), "t1", "u1", gdpr.RequestMeta{
		IP: "203.0.113.42", UserAgent: "browser",
	})
	if err != nil {
		t.Fatalf("committed deletion returned cleanup error: %v", err)
	}
	if !retainUntil.Equal(now.Add(48 * time.Hour)) {
		t.Fatalf("retain until = %s", retainUntil)
	}
	if sessions.calls != 1 {
		t.Fatalf("session cleanup attempts = %d, want 1", sessions.calls)
	}
	requests, err := store.Due(context.Background(), now.Add(100*time.Hour), 10)
	if err != nil || len(requests) != 1 {
		t.Fatalf("deletion request not committed: %v, %v", requests, err)
	}
	audits := store.Audits()
	if len(audits) != 1 {
		t.Fatalf("audit facts = %d, want 1", len(audits))
	}
	got := audits[0]
	if got.ActorID != "u1" || got.Action != "user.deletion_requested" || got.Resource != "u1" ||
		got.Outcome != "success" || got.IP != "203.0.113.42" || got.UserAgent != "browser" {
		t.Fatalf("unexpected audit fact: %+v", got)
	}
	if got.Details["retain_until"] != now.Add(48*time.Hour).Format("2006-01-02T15:04:05Z") {
		t.Fatalf("audit retain_until = %v", got.Details["retain_until"])
	}
}

type failingDeletionStore struct {
	*gdpr.MemoryStore
	err error
}

func (s *failingDeletionStore) RequestDeletion(context.Context, domain.DeletionRequest, gdpr.AuditFact) (time.Time, error) {
	return time.Time{}, s.err
}

func TestPurgerRejectsInvalidConfigAndRunsOnce(t *testing.T) {
	if _, err := gdpr.NewPurger(gdpr.NewMemoryStore(), 0, 10); err == nil {
		t.Fatal("zero interval accepted")
	}
	store := gdpr.NewMemoryStore()
	if _, err := store.RequestDeletion(context.Background(), domain.DeletionRequest{
		ID: "dr_1", TenantID: "t1", UserID: "u1", Status: "pending", RetainUntil: time.Now().Add(-time.Hour),
	}, gdpr.AuditFact{}); err != nil {
		t.Fatal(err)
	}
	purger, err := gdpr.NewPurger(store, time.Hour, 10)
	if err != nil {
		t.Fatal(err)
	}
	if count, err := purger.RunOnce(context.Background()); err != nil || count != 1 {
		t.Fatalf("run once = %d, %v", count, err)
	}
}
