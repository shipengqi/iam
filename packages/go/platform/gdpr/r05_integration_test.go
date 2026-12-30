package gdpr_test

import (
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/gdpr"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
)

func r05Request(tid, uid, id string, now time.Time) domain.DeletionRequest {
	return domain.DeletionRequest{
		ID: id, TenantID: tid, UserID: uid,
		RequestedAt: now, RetainUntil: now.Add(48 * time.Hour), Status: "pending",
	}
}

func r05Audit(uid string, request domain.DeletionRequest) gdpr.AuditFact {
	return gdpr.AuditFact{
		ActorID: uid, Action: "user.deletion_requested", Resource: uid, Outcome: "success",
		IP: "203.0.113.9", UserAgent: "ua-r05",
		Details: map[string]any{"retain_until": request.RetainUntil.UTC().Format("2006-01-02T15:04:05Z")},
	}
}

func r05Outbox(t *testing.T, gdb *gorm.DB, tid string) map[string]uow.Outbox {
	t.Helper()
	var rows []uow.Outbox
	if err := gdb.Where("tenant_id = ?", tid).Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	out := make(map[string]uow.Outbox, len(rows))
	for _, row := range rows {
		out[row.Topic] = row
	}
	return out
}

func r05Envelope(t *testing.T, row uow.Outbox) mq.Event {
	t.Helper()
	var ev mq.Event
	if err := json.Unmarshal([]byte(row.EventJSON), &ev); err != nil {
		t.Fatal(err)
	}
	return ev
}

// R05：账号软删、删除请求、凭据代际、policy_version 与持久审计在同一事务提交；
// 重复请求重放原保留期，不重复写审计或递增版本。
func TestRequestDeletionCommitsRequestAccountAuditAndPolicyAtomically(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	t.Cleanup(func() { _ = gdb.Exec("DELETE FROM deletion_requests WHERE tenant_id = ?", tid).Error })
	store := gdpr.NewGormStore(db.New(gdb))

	var beforeUser domain.User
	if err := gdb.First(&beforeUser, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	var beforeTenant domain.Tenant
	if err := gdb.First(&beforeTenant, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	request := r05Request(tid, uid, "dr_"+tid, now)
	retainUntil, err := store.RequestDeletion(ctx, request, r05Audit(uid, request))
	if err != nil {
		t.Fatalf("request deletion: %v", err)
	}
	if !retainUntil.Equal(request.RetainUntil) {
		t.Fatalf("retain_until = %s, want %s", retainUntil, request.RetainUntil)
	}

	var user domain.User
	if err := gdb.First(&user, "id = ?", uid).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("user must be soft-deleted, err=%v", err)
	}
	var raw domain.User
	if err := gdb.Unscoped().First(&raw, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if !raw.DeletedAt.Valid || raw.CredentialVersion != beforeUser.CredentialVersion+1 || raw.Version != beforeUser.Version+1 {
		t.Fatalf("user after deletion = %+v (before %+v)", raw, beforeUser)
	}
	var stored domain.DeletionRequest
	if err := gdb.Where("id = ?", request.ID).First(&stored).Error; err != nil {
		t.Fatalf("deletion request not persisted: %v", err)
	}
	if stored.Status != "pending" || !stored.RetainUntil.Equal(request.RetainUntil) {
		t.Fatalf("stored deletion request = %+v", stored)
	}
	var tenant domain.Tenant
	if err := gdb.First(&tenant, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	if tenant.PolicyVersion != beforeTenant.PolicyVersion+1 {
		t.Fatalf("policy_version = %d, want %d", tenant.PolicyVersion, beforeTenant.PolicyVersion+1)
	}

	rows := r05Outbox(t, gdb, tid)
	if len(rows) != 2 {
		t.Fatalf("outbox rows = %d, want audit + policy hint", len(rows))
	}
	hint, ok := rows["policy"]
	if !ok {
		t.Fatalf("missing policy hint: %+v", rows)
	}
	if ev := r05Envelope(t, hint); ev.Type != mq.EventPolicyChanged {
		t.Fatalf("policy hint type = %q", ev.Type)
	}
	auditRow, ok := rows["audit"]
	if !ok {
		t.Fatalf("missing audit fact: %+v", rows)
	}
	if hint.ID == auditRow.ID {
		t.Fatal("policy hint and audit fact share one event ID")
	}
	auditEnv := r05Envelope(t, auditRow)
	if auditEnv.Type != mq.EventAuditLogged {
		t.Fatalf("audit event type = %q", auditEnv.Type)
	}
	var event notify.AuditEvent
	if err := json.Unmarshal(auditEnv.Payload, &event); err != nil {
		t.Fatal(err)
	}
	if event.ActorID != uid || event.Action != "user.deletion_requested" || event.Resource != uid ||
		event.Outcome != "success" || event.IP != "203.0.113.9" || event.UserAgent != "ua-r05" {
		t.Fatalf("audit event = %+v", event)
	}
	if event.Details["retain_until"] != request.RetainUntil.UTC().Format("2006-01-02T15:04:05Z") {
		t.Fatalf("audit details = %+v", event.Details)
	}

	// 重复请求：返回原保留期，不重复写审计、不再递增 policy_version/credential_version。
	dup := r05Request(tid, uid, "dr_dup_"+tid, now.Add(time.Hour))
	again, err := store.RequestDeletion(ctx, dup, r05Audit(uid, dup))
	if err != nil {
		t.Fatalf("duplicate request: %v", err)
	}
	if !again.Equal(request.RetainUntil) {
		t.Fatalf("duplicate retain_until = %s, want original %s", again, request.RetainUntil)
	}
	if got := len(r05Outbox(t, gdb, tid)); got != 2 {
		t.Fatalf("duplicate request wrote extra outbox rows: %d", got)
	}
	var afterDupTenant domain.Tenant
	if err := gdb.First(&afterDupTenant, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	if afterDupTenant.PolicyVersion != tenant.PolicyVersion {
		t.Fatalf("duplicate bumped policy_version to %d", afterDupTenant.PolicyVersion)
	}
	var afterDupUser domain.User
	if err := gdb.Unscoped().First(&afterDupUser, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if afterDupUser.CredentialVersion != raw.CredentialVersion {
		t.Fatalf("duplicate bumped credential_version to %d", afterDupUser.CredentialVersion)
	}
	var count int64
	if err := gdb.Model(&domain.DeletionRequest{}).Where("tenant_id = ? AND user_id = ?", tid, uid).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("deletion requests = %d, want 1", count)
	}
}

// R05：审计事实写入失败必须整体回滚，且提交前不得先清理 Redis 会话。
func TestRequestDeletionRollsBackEverythingBeforeCommit(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	t.Cleanup(func() { _ = gdb.Exec("DELETE FROM deletion_requests WHERE tenant_id = ?", tid).Error })
	store := gdpr.NewGormStore(db.New(gdb))

	const callback = "r05-fail-outbox"
	if err := gdb.Callback().Create().Before("gorm:create").Register(callback, func(tx *gorm.DB) {
		if tx.Statement.Table == "outbox_events" {
			tx.AddError(errors.New("outbox unavailable"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gdb.Callback().Create().Remove(callback) })

	var beforeUser domain.User
	if err := gdb.First(&beforeUser, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	var beforeTenant domain.Tenant
	if err := gdb.First(&beforeTenant, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	sessions := &revoker{}
	svc := gdpr.NewWithConfig(store, sessions, 48*time.Hour, time.Now)
	if _, err := svc.RequestDeletion(ctx, tid, uid, gdpr.RequestMeta{IP: "203.0.113.9", UserAgent: "ua"}); err == nil {
		t.Fatal("audit failure must fail the deletion request")
	}
	if sessions.calls != 0 {
		t.Fatalf("session cleanup called before commit: %d", sessions.calls)
	}
	var afterUser domain.User
	if err := gdb.First(&afterUser, "id = ?", uid).Error; err != nil {
		t.Fatalf("user must remain active after rollback: %v", err)
	}
	if afterUser.CredentialVersion != beforeUser.CredentialVersion || afterUser.Version != beforeUser.Version {
		t.Fatalf("user partially mutated: %+v", afterUser)
	}
	var tenant domain.Tenant
	if err := gdb.First(&tenant, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	if tenant.PolicyVersion != beforeTenant.PolicyVersion {
		t.Fatalf("policy_version partially mutated: %d", tenant.PolicyVersion)
	}
	var requests int64
	if err := gdb.Model(&domain.DeletionRequest{}).Where("tenant_id = ?", tid).Count(&requests).Error; err != nil || requests != 0 {
		t.Fatalf("deletion request persisted on rollback: %d %v", requests, err)
	}
	var outbox int64
	if err := gdb.Table("outbox_events").Where("tenant_id = ?", tid).Count(&outbox).Error; err != nil || outbox != 0 {
		t.Fatalf("outbox rows persisted on rollback: %d %v", outbox, err)
	}
}

// R05：并发删除请求只能落一行请求、一次版本递增和一组审计事实。
func TestConcurrentRequestDeletionIsIdempotent(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	t.Cleanup(func() { _ = gdb.Exec("DELETE FROM deletion_requests WHERE tenant_id = ?", tid).Error })
	store := gdpr.NewGormStore(db.New(gdb))

	var beforeUser domain.User
	if err := gdb.First(&beforeUser, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	var beforeTenant domain.Tenant
	if err := gdb.First(&beforeTenant, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	var wg sync.WaitGroup
	results := make([]time.Time, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := r05Request(tid, uid, "dr_"+tid+"_"+string(rune('a'+i)), now)
			results[i], errs[i] = store.RequestDeletion(ctx, req, r05Audit(uid, req))
		}(i)
	}
	wg.Wait()
	for i := range errs {
		if errs[i] != nil {
			t.Fatalf("concurrent request %d: %v", i, errs[i])
		}
	}
	if !results[0].Equal(results[1]) {
		t.Fatalf("concurrent retain_until mismatch: %s vs %s", results[0], results[1])
	}
	var raw domain.User
	if err := gdb.Unscoped().First(&raw, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if raw.CredentialVersion != beforeUser.CredentialVersion+1 {
		t.Fatalf("credential_version = %d, want %d", raw.CredentialVersion, beforeUser.CredentialVersion+1)
	}
	var tenant domain.Tenant
	if err := gdb.First(&tenant, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	if tenant.PolicyVersion != beforeTenant.PolicyVersion+1 {
		t.Fatalf("policy_version = %d, want %d", tenant.PolicyVersion, beforeTenant.PolicyVersion+1)
	}
	var requests int64
	if err := gdb.Model(&domain.DeletionRequest{}).Where("tenant_id = ?", tid).Count(&requests).Error; err != nil || requests != 1 {
		t.Fatalf("deletion requests = %d, want 1 (err=%v)", requests, err)
	}
	if got := len(r05Outbox(t, gdb, tid)); got != 2 {
		t.Fatalf("outbox rows = %d, want 2", got)
	}
}

// R05：到期硬删清理角色/成员关系时同事务推进 policy_version 并写策略提示与审计。
func TestPurgeBumpsPolicyVersionAtomically(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	t.Cleanup(func() { _ = gdb.Exec("DELETE FROM deletion_requests WHERE tenant_id = ?", tid).Error })
	store := gdpr.NewGormStore(db.New(gdb))
	now := time.Now().UTC()
	request := r05Request(tid, uid, "dr_purge_"+tid, now)
	request.RetainUntil = now.Add(-time.Hour)
	if err := gdb.Create(&request).Error; err != nil {
		t.Fatal(err)
	}
	var beforeTenant domain.Tenant
	if err := gdb.First(&beforeTenant, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.Purge(ctx, request); err != nil {
		t.Fatalf("purge: %v", err)
	}
	var user domain.User
	if err := gdb.Unscoped().First(&user, "id = ?", uid).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("user must be hard-deleted, err=%v", err)
	}
	var stored domain.DeletionRequest
	if err := gdb.Where("id = ?", request.ID).First(&stored).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Status != "purged" || stored.CompletedAt == nil {
		t.Fatalf("purged request = %+v", stored)
	}
	var tenant domain.Tenant
	if err := gdb.First(&tenant, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	if tenant.PolicyVersion != beforeTenant.PolicyVersion+1 {
		t.Fatalf("policy_version = %d, want %d", tenant.PolicyVersion, beforeTenant.PolicyVersion+1)
	}
	rows := r05Outbox(t, gdb, tid)
	if len(rows) != 2 {
		t.Fatalf("outbox rows = %d, want audit + policy hint", len(rows))
	}
	if ev := r05Envelope(t, rows["policy"]); ev.Type != mq.EventPolicyChanged {
		t.Fatalf("policy hint type = %q", ev.Type)
	}
	auditEnv := r05Envelope(t, rows["audit"])
	if auditEnv.Type != mq.EventAuditLogged {
		t.Fatalf("audit event type = %q", auditEnv.Type)
	}
	var event notify.AuditEvent
	if err := json.Unmarshal(auditEnv.Payload, &event); err != nil {
		t.Fatal(err)
	}
	if event.Action != "user.purged" || event.Resource != uid {
		t.Fatalf("purge audit event = %+v", event)
	}
}
