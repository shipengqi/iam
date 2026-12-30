package consumer_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/worker/internal/consumer"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/auditchain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/mq"
)

func r20Event(tenant string, idx int) notify.AuditEvent {
	return notify.AuditEvent{
		ID: fmt.Sprintf("r20_%s_%03d", tenant, idx), TenantID: tenant,
		ActorID: "u_actor", Action: "login", Resource: "auth", Outcome: "success",
		OccurredAt: time.Now().UTC().Add(time.Duration(idx) * time.Millisecond),
		Details:    map[string]any{"idx": idx},
	}
}

func r20Seed(ctx context.Context, sink *consumer.GormAuditSink, tenant string, start, count int) error {
	for i := 0; i < count; i++ {
		event := r20Event(tenant, start+i)
		body, err := json.Marshal(event)
		if err != nil {
			return err
		}
		envelope := mq.Event{
			ID: event.ID, Type: mq.EventAuditLogged, TenantID: event.TenantID,
			Payload: body, OccurredAt: event.OccurredAt,
		}
		if err := sink.SaveAudit(ctx, event, envelope); err != nil {
			return err
		}
	}
	return nil
}

// r20SeedT fails the test if seeding fails; used outside goroutines.
func r20SeedT(t *testing.T, ctx context.Context, sink *consumer.GormAuditSink, tenant string, start, count int) {
	t.Helper()
	if err := r20Seed(ctx, sink, tenant, start, count); err != nil {
		t.Fatalf("seed audit: %v", err)
	}
}

func TestR20VerifyWithCheckpointAndIncremental(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	store := db.New(gdb)
	sink := consumer.NewGormAuditSink(store)
	signer, err := auditchain.NewHMACCheckpointSigner([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	chain := auditchain.New(store, signer)
	r20SeedT(t, ctx, sink, tenant, 0, 5)

	cp, err := chain.ExportCheckpoint(ctx, tenant)
	if err != nil {
		t.Fatalf("export checkpoint: %v", err)
	}
	if cp.Sequence != 5 {
		t.Fatalf("checkpoint sequence = %d, want 5", cp.Sequence)
	}
	verified, err := chain.VerifyWithCheckpoint(ctx, tenant)
	if err != nil {
		t.Fatalf("verify with checkpoint: %v", err)
	}
	if verified.Head.Sequence != 5 || verified.Head.HeadHash != cp.HeadHash ||
		verified.Checkpoint == nil || verified.Checkpoint.Sequence != 5 || verified.Incremental {
		t.Fatalf("verification = %+v", verified)
	}

	// 检查点落后于链头时，管理端结果仍必须返回当前链头。
	r20SeedT(t, ctx, sink, tenant, 5, 2)
	verified, err = chain.VerifyWithCheckpoint(ctx, tenant)
	if err != nil {
		t.Fatalf("verify with stale checkpoint: %v", err)
	}
	if verified.Head.Sequence != 7 || verified.Checkpoint == nil || verified.Checkpoint.Sequence != 5 {
		t.Fatalf("stale checkpoint verification = %+v", verified)
	}
	if verified.Head.HeadHash == verified.Checkpoint.HeadHash {
		t.Fatal("chain head hash was overwritten by checkpoint hash")
	}
	incremental, err := chain.VerifyIncremental(ctx, tenant)
	if err != nil {
		t.Fatalf("incremental verify: %v", err)
	}
	if !incremental.Incremental || incremental.Head.Sequence != 7 ||
		incremental.Checkpoint == nil || incremental.Checkpoint.Sequence != 5 {
		t.Fatalf("incremental verification = %+v", incremental)
	}

	cp2, err := chain.ExportCheckpoint(ctx, tenant)
	if err != nil {
		t.Fatalf("export second checkpoint: %v", err)
	}
	if cp2.Sequence != 7 {
		t.Fatalf("second checkpoint sequence = %d, want 7", cp2.Sequence)
	}
	incremental, err = chain.VerifyIncremental(ctx, tenant)
	if err != nil {
		t.Fatalf("incremental verify at head: %v", err)
	}
	if incremental.Head.Sequence != 7 || incremental.Checkpoint.Sequence != 7 {
		t.Fatalf("at-head incremental verification = %+v", incremental)
	}
}

func TestR20TamperTruncationAndCheckpointUnavailable(t *testing.T) {
	signer, err := auditchain.NewHMACCheckpointSigner([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("prefix tamper detected by full verification", func(t *testing.T) {
		gdb, ctx, tenant, _ := dbtest.New(t)
		store := db.New(gdb)
		sink := consumer.NewGormAuditSink(store)
		chain := auditchain.New(store, signer)
		r20SeedT(t, ctx, sink, tenant, 0, 4)
		if _, err := chain.ExportCheckpoint(ctx, tenant); err != nil {
			t.Fatal(err)
		}
		if err := gdb.Model(&domain.AuditLog{}).
			Where("tenant_id = ? AND sequence = ?", tenant, 1).
			Update("target", "rewritten").Error; err != nil {
			t.Fatal(err)
		}
		if _, err := chain.Verify(ctx, tenant); err == nil {
			t.Fatal("full verify must detect prefix tamper")
		}
		if _, err := chain.VerifyWithCheckpoint(ctx, tenant); err == nil {
			t.Fatal("single-pass verify must detect prefix tamper")
		}
		if _, err := chain.VerifyCheckpoint(ctx, tenant); err == nil {
			t.Fatal("checkpoint verify must detect prefix tamper")
		}
	})

	t.Run("suffix tamper detected incrementally", func(t *testing.T) {
		gdb, ctx, tenant, _ := dbtest.New(t)
		store := db.New(gdb)
		sink := consumer.NewGormAuditSink(store)
		chain := auditchain.New(store, signer)
		r20SeedT(t, ctx, sink, tenant, 0, 2)
		if _, err := chain.ExportCheckpoint(ctx, tenant); err != nil {
			t.Fatal(err)
		}
		r20SeedT(t, ctx, sink, tenant, 2, 2)
		if err := gdb.Model(&domain.AuditLog{}).
			Where("tenant_id = ? AND sequence = ?", tenant, 3).
			Update("target", "rewritten").Error; err != nil {
			t.Fatal(err)
		}
		if _, err := chain.VerifyIncremental(ctx, tenant); err == nil {
			t.Fatal("incremental verify must detect suffix tamper")
		}
	})

	t.Run("prefix truncation detected incrementally", func(t *testing.T) {
		gdb, ctx, tenant, _ := dbtest.New(t)
		store := db.New(gdb)
		sink := consumer.NewGormAuditSink(store)
		chain := auditchain.New(store, signer)
		r20SeedT(t, ctx, sink, tenant, 0, 4)
		if _, err := chain.ExportCheckpoint(ctx, tenant); err != nil {
			t.Fatal(err)
		}
		if err := gdb.Where("tenant_id = ? AND sequence = ?", tenant, 2).
			Delete(&domain.AuditLog{}).Error; err != nil {
			t.Fatal(err)
		}
		if _, err := chain.VerifyIncremental(ctx, tenant); err == nil {
			t.Fatal("incremental verify must detect deleted prefix row")
		}
		if _, err := chain.Verify(ctx, tenant); err == nil {
			t.Fatal("full verify must detect deleted prefix row")
		}
	})

	t.Run("tail truncation detected incrementally", func(t *testing.T) {
		gdb, ctx, tenant, _ := dbtest.New(t)
		store := db.New(gdb)
		sink := consumer.NewGormAuditSink(store)
		chain := auditchain.New(store, signer)
		r20SeedT(t, ctx, sink, tenant, 0, 2)
		if _, err := chain.ExportCheckpoint(ctx, tenant); err != nil {
			t.Fatal(err)
		}
		r20SeedT(t, ctx, sink, tenant, 2, 2)
		if err := gdb.Where("tenant_id = ? AND sequence = ?", tenant, 4).
			Delete(&domain.AuditLog{}).Error; err != nil {
			t.Fatal(err)
		}
		if _, err := chain.VerifyIncremental(ctx, tenant); err == nil {
			t.Fatal("incremental verify must detect truncated suffix")
		}
	})

	t.Run("invalid checkpoint signature fails closed", func(t *testing.T) {
		gdb, ctx, tenant, _ := dbtest.New(t)
		store := db.New(gdb)
		sink := consumer.NewGormAuditSink(store)
		chain := auditchain.New(store, signer)
		r20SeedT(t, ctx, sink, tenant, 0, 3)
		if _, err := chain.ExportCheckpoint(ctx, tenant); err != nil {
			t.Fatal(err)
		}
		if err := gdb.Model(&auditchain.Checkpoint{}).
			Where("tenant_id = ?", tenant).Update("signature", "deadbeef").Error; err != nil {
			t.Fatal(err)
		}
		if _, err := chain.VerifyWithCheckpoint(ctx, tenant); err == nil {
			t.Fatal("invalid checkpoint signature must fail verification")
		}
		if _, err := chain.VerifyIncremental(ctx, tenant); err == nil {
			t.Fatal("invalid checkpoint signature must fail incremental verification")
		}
		if _, err := chain.ExportCheckpoint(ctx, tenant); err == nil {
			t.Fatal("export must not sign after checkpoint signature mismatch")
		}
		if _, err := chain.Verify(ctx, tenant); err != nil {
			t.Fatalf("full chain verify should still work independently: %v", err)
		}
	})

	t.Run("missing signer and missing checkpoint behavior", func(t *testing.T) {
		gdb, ctx, tenant, _ := dbtest.New(t)
		store := db.New(gdb)
		sink := consumer.NewGormAuditSink(store)
		noSigner := auditchain.New(store, nil)
		r20SeedT(t, ctx, sink, tenant, 0, 2)

		// 尚无检查点时，增量入口退回完整校验。
		verified, err := noSigner.VerifyIncremental(ctx, tenant)
		if err != nil {
			t.Fatalf("incremental verify without checkpoint: %v", err)
		}
		if verified.Incremental || verified.Checkpoint != nil || verified.Head.Sequence != 2 {
			t.Fatalf("verification without checkpoint = %+v", verified)
		}
		if _, err := noSigner.ExportCheckpoint(ctx, tenant); !errors.Is(err, auditchain.ErrCheckpointSignerMissing) {
			t.Fatalf("export without signer err = %v", err)
		}
		if _, err := noSigner.VerifyCheckpoint(ctx, tenant); !errors.Is(err, auditchain.ErrCheckpointSignerMissing) {
			t.Fatalf("verify checkpoint without signer err = %v", err)
		}
		if _, err := noSigner.VerifyWithCheckpoint(ctx, tenant); !errors.Is(err, auditchain.ErrCheckpointSignerMissing) {
			t.Fatalf("verify with checkpoint without signer err = %v", err)
		}

		// 有检查点但缺签名密钥时必须 fail-closed，不能悄悄退回全量/忽略签名。
		signed := auditchain.New(store, signer)
		if _, err := signed.ExportCheckpoint(ctx, tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := noSigner.VerifyIncremental(ctx, tenant); !errors.Is(err, auditchain.ErrCheckpointSignerMissing) {
			t.Fatalf("incremental verify with checkpoint but no signer err = %v", err)
		}
	})
}

func TestR20ConcurrentAppendDuringVerification(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	store := db.New(gdb)
	sink := consumer.NewGormAuditSink(store)
	signer, err := auditchain.NewHMACCheckpointSigner([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	chain := auditchain.New(store, signer)
	r20SeedT(t, ctx, sink, tenant, 0, 3)
	if _, err := chain.ExportCheckpoint(ctx, tenant); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		done <- r20Seed(ctx, sink, tenant, 3, 8)
	}()
	for i := 0; i < 15; i++ {
		if _, err := chain.VerifyIncremental(ctx, tenant); err != nil {
			t.Fatalf("incremental verify during append %d: %v", i, err)
		}
		if _, err := chain.VerifyWithCheckpoint(ctx, tenant); err != nil {
			t.Fatalf("single-pass verify during append %d: %v", i, err)
		}
	}
	if err := <-done; err != nil {
		t.Fatalf("concurrent append: %v", err)
	}
	final, err := chain.VerifyIncremental(ctx, tenant)
	if err != nil {
		t.Fatalf("final incremental verify: %v", err)
	}
	if final.Head.Sequence != 11 {
		t.Fatalf("final head sequence = %d, want 11", final.Head.Sequence)
	}
}

func TestR20ExportAllContinuesAcrossTenantsAndAppliesTimeout(t *testing.T) {
	gdb, ctx, healthy, _ := dbtest.New(t)
	_, _, broken, _ := dbtest.New(t)
	store := db.New(gdb)
	sink := consumer.NewGormAuditSink(store)
	signer, err := auditchain.NewHMACCheckpointSigner([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	chain := auditchain.New(store, signer)
	r20SeedT(t, ctx, sink, healthy, 0, 2)
	r20SeedT(t, ctx, sink, broken, 0, 2)
	if err := gdb.Model(&domain.AuditLog{}).
		Where("tenant_id = ? AND sequence = ?", broken, 1).
		Update("target", "rewritten").Error; err != nil {
		t.Fatal(err)
	}

	checkpoints, err := chain.ExportAllWithTimeout(ctx, 5*time.Second)
	if err == nil {
		t.Fatal("export all must report tampered tenant")
	}
	if !strings.Contains(err.Error(), broken) {
		t.Fatalf("error = %v, want broken tenant %s", err, broken)
	}
	foundHealthy := false
	for _, cp := range checkpoints {
		if cp.TenantID == healthy {
			foundHealthy = true
		}
		if cp.TenantID == broken {
			t.Fatalf("tampered tenant must not produce a checkpoint: %+v", cp)
		}
	}
	if !foundHealthy {
		t.Fatalf("healthy tenant %s was not exported alongside failed tenant: %+v", healthy, checkpoints)
	}

	// 每个租户独立超时：极短预算下所有租户都应各自失败并被聚合，而不是中途放弃。
	_, timeoutErr := chain.ExportAllWithTimeout(ctx, time.Nanosecond)
	if timeoutErr == nil {
		t.Fatal("expired per-tenant budget must return an error")
	}
	if !strings.Contains(timeoutErr.Error(), healthy) || !strings.Contains(timeoutErr.Error(), broken) {
		t.Fatalf("timeout errors must cover each tenant, got %v", timeoutErr)
	}
}
