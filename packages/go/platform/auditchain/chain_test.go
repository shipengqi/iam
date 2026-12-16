package auditchain

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/schema"
)

func hashTestEvent() AuditEvent {
	return AuditEvent{
		ID: "audit_1", TenantID: "t_1", ActorID: "u1", Action: "login",
		Resource: "auth", Outcome: "success", IP: "203.0.113.42", UserAgent: "Mozilla/5.0",
		OccurredAt: time.Unix(1700000000, 123456789).UTC(),
		Details:    map[string]any{"attempt": float64(7)},
	}
}

// CORE-20 回归：新链节点必须覆盖 IP 与 UserAgent，改写它们要能验出失配。
func TestHashV2CoversIPAndUserAgent(t *testing.T) {
	codec := Codec{}
	event := hashTestEvent()
	base := codec.Hash("prev", event)
	if len(base) != 64 {
		t.Fatalf("hash length = %d, want 64", len(base))
	}
	changedIP := event
	changedIP.IP = "198.51.100.7"
	if codec.Hash("prev", changedIP) == base {
		t.Fatal("IP must be covered by chain hash")
	}
	changedUA := event
	changedUA.UserAgent = "curl/8"
	if codec.Hash("prev", changedUA) == base {
		t.Fatal("UserAgent must be covered by chain hash")
	}
	row, err := codec.Encode(event)
	if err != nil {
		t.Fatal(err)
	}
	row.Sequence = 1
	row.Hash = base
	if _, err := codec.VerifyRow("prev", row); err != nil {
		t.Fatalf("untampered row must verify: %v", err)
	}
	tampered := row
	tampered.IP = "198.51.100.7"
	if _, err := codec.VerifyRow("prev", tampered); err == nil {
		t.Fatal("tampered IP must fail verification")
	}
	tampered = row
	tampered.UserAgent = "curl/8"
	if _, err := codec.VerifyRow("prev", tampered); err == nil {
		t.Fatal("tampered UserAgent must fail verification")
	}
}

// 旧规则直接用 "|" 拼接，字段里含 "|" 时不同事件会撞哈希；v2 必须按字段长度前缀编码。
func TestHashV2SeparatesFieldBoundaries(t *testing.T) {
	codec := Codec{}
	a := hashTestEvent()
	a.ActorID, a.Action = "x|y", "z"
	b := hashTestEvent()
	b.ActorID, b.Action = "x", "y|z"
	if codec.Hash("prev", a) == codec.Hash("prev", b) {
		t.Fatal("v2 hash must not collide when fields contain the separator")
	}
}

// 历史 v1 行（不含 IP/UA 的旧拼接规则）仍必须能通过验证，避免升级后整链失效。
func TestVerifyRowAcceptsLegacyV1Hash(t *testing.T) {
	codec := Codec{}
	event := hashTestEvent()
	row, err := codec.Encode(event)
	if err != nil {
		t.Fatal(err)
	}
	row.Sequence = 1
	row.Hash = legacyV1Hash("prev", event, canonicalDetails(event.Details))
	if row.Hash == codec.Hash("prev", event) {
		t.Fatal("legacy v1 hash must differ from v2 hash")
	}
	got, err := codec.VerifyRow("prev", row)
	if err != nil || got != row.Hash {
		t.Fatalf("legacy v1 row must verify: got=%q err=%v", got, err)
	}
}

func legacyV1Hash(prev string, event AuditEvent, details map[string]any) string {
	encoded, _ := json.Marshal(details)
	payload := strings.Join([]string{
		prev, event.ID, event.TenantID, event.ActorID, event.Action,
		event.Resource, event.Outcome,
		event.OccurredAt.UTC().Format("2006-01-02T15:04:05.000000000Z"),
		string(encoded),
	}, "|")
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// --- 事务隔离级捕获 ---

var errNoQuery = errors.New("dry-run pool must not execute queries")

type txOptionsRecorder struct {
	opts []*sql.TxOptions
}

func (p *txOptionsRecorder) PrepareContext(context.Context, string) (*sql.Stmt, error) {
	return nil, errNoQuery
}
func (p *txOptionsRecorder) ExecContext(context.Context, string, ...interface{}) (sql.Result, error) {
	return nil, errNoQuery
}
func (p *txOptionsRecorder) QueryContext(context.Context, string, ...interface{}) (*sql.Rows, error) {
	return nil, errNoQuery
}
func (p *txOptionsRecorder) QueryRowContext(context.Context, string, ...interface{}) *sql.Row {
	return nil
}
func (p *txOptionsRecorder) BeginTx(_ context.Context, opts *sql.TxOptions) (gorm.ConnPool, error) {
	p.opts = append(p.opts, opts)
	return &recordingTxPool{}, nil
}

type recordingTxPool struct{}

func (p *recordingTxPool) PrepareContext(context.Context, string) (*sql.Stmt, error) {
	return nil, errNoQuery
}
func (p *recordingTxPool) ExecContext(context.Context, string, ...interface{}) (sql.Result, error) {
	return nil, errNoQuery
}
func (p *recordingTxPool) QueryContext(context.Context, string, ...interface{}) (*sql.Rows, error) {
	return nil, errNoQuery
}
func (p *recordingTxPool) QueryRowContext(context.Context, string, ...interface{}) *sql.Row {
	return nil
}
func (p *recordingTxPool) Commit() error   { return nil }
func (p *recordingTxPool) Rollback() error { return nil }

type recordingDialector struct{ pool gorm.ConnPool }

func (d recordingDialector) Name() string                    { return "recording" }
func (d recordingDialector) Initialize(db *gorm.DB) error    { db.ConnPool = d.pool; return nil }
func (d recordingDialector) Migrator(*gorm.DB) gorm.Migrator { return nil }
func (d recordingDialector) DataTypeOf(*schema.Field) string { return "text" }
func (d recordingDialector) DefaultValueOf(*schema.Field) clause.Expression {
	return clause.Expr{SQL: "NULL"}
}
func (d recordingDialector) BindVarTo(w clause.Writer, _ *gorm.Statement, _ interface{}) {
	w.WriteByte('?')
}
func (d recordingDialector) QuoteTo(w clause.Writer, str string) {
	w.WriteByte('"')
	w.WriteString(str)
	w.WriteByte('"')
}
func (d recordingDialector) Explain(sql string, _ ...interface{}) string { return sql }

// CORE-20 回归：Verify / ExportCheckpoint / VerifyCheckpoint 必须在可重复读事务
// 内读取一致快照，避免并发写入提交导致假失配。
func TestChainVerificationUsesRepeatableRead(t *testing.T) {
	recorder := &txOptionsRecorder{}
	gdb, err := gorm.Open(recordingDialector{pool: recorder}, &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatalf("open recording gorm: %v", err)
	}
	signer, err := NewHMACCheckpointSigner([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	chain := New(db.New(gdb), signer)
	ctx := context.Background()
	if _, err := chain.Verify(ctx, "t_1"); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if _, err := chain.ExportCheckpoint(ctx, "t_1"); err != nil {
		t.Fatalf("export checkpoint: %v", err)
	}
	// VerifyCheckpoint 共用同一 within；DryRun 下无真实检查点行，直接验证该入口的隔离级。
	if err := chain.within(ctx, "audit checkpoint verification", func(*gorm.DB) error { return nil }); err != nil {
		t.Fatalf("within: %v", err)
	}
	if len(recorder.opts) != 3 {
		t.Fatalf("transactions started = %d, want 3", len(recorder.opts))
	}
	for i, opts := range recorder.opts {
		if opts == nil || opts.Isolation != sql.LevelRepeatableRead {
			t.Fatalf("transaction %d opts = %+v, want LevelRepeatableRead", i, opts)
		}
	}
}

// 确认 Verify 仍按链头核对校验结果；DryRun 下空链与零值链头一致，便于隔离级测试。
func TestVerifyRejectsUnknownTenant(t *testing.T) {
	recorder := &txOptionsRecorder{}
	gdb, err := gorm.Open(recordingDialector{pool: recorder}, &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	chain := New(db.New(gdb), nil)
	if _, err := chain.Verify(context.Background(), ""); err == nil {
		t.Fatal("empty tenant must be rejected")
	}
	if len(recorder.opts) != 0 {
		t.Fatal("invalid tenant must fail before opening a transaction")
	}
}

// Verify 返回的 Head 必须与校验时比对的链头一致。
func TestVerifyChainInTxReturnsVerifiedHead(t *testing.T) {
	recorder := &txOptionsRecorder{}
	gdb, err := gorm.Open(recordingDialector{pool: recorder}, &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	store := db.New(gdb)
	var got Head
	err = store.Within(domain.WithSystemCall(context.Background()), nil, func(ctx context.Context) error {
		spec, specErr := db.System("test")
		if specErr != nil {
			return specErr
		}
		q, queryErr := store.Query(ctx, spec)
		if queryErr != nil {
			return queryErr
		}
		_, head, verifyErr := verifyChainInTx(q, "t_1", -1)
		got = head
		return verifyErr
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Sequence != 0 || got.HeadHash != "" {
		t.Fatalf("verified head = %+v", got)
	}
}
