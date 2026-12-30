package auditchain

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
)

func r20Rows(t *testing.T, n int) []domain.AuditLog {
	t.Helper()
	codec := Codec{}
	rows := make([]domain.AuditLog, 0, n)
	prev := ""
	for i := 1; i <= n; i++ {
		event := AuditEvent{
			ID: fmt.Sprintf("r20_evt_%d", i), TenantID: "t_r20",
			ActorID: "u1", Action: "login", Resource: "auth", Outcome: "success",
			OccurredAt: time.Unix(1700000000+int64(i), 0).UTC(),
			Details:    map[string]any{"i": i},
		}
		row, err := codec.Encode(event)
		if err != nil {
			t.Fatal(err)
		}
		row.Sequence = int64(i)
		row.Hash = codec.Hash(prev, event)
		prev = row.Hash
		rows = append(rows, row)
	}
	return rows
}

func r20Loader(rows []domain.AuditLog, upTo int64) chainLoader {
	return func(after int64, limit int) ([]domain.AuditLog, error) {
		out := make([]domain.AuditLog, 0, limit)
		for _, row := range rows {
			if row.Sequence <= after {
				continue
			}
			if upTo >= 0 && row.Sequence > upTo {
				break
			}
			out = append(out, row)
			if len(out) == limit {
				break
			}
		}
		return out, nil
	}
}

// R20：单遍扫描必须能捕获检查点序列处的规范哈希，供管理端一次扫描同时
// 校验链头与检查点，不再做第二遍前缀扫描。
func TestR20WalkChainCapturesCheckpointHash(t *testing.T) {
	rows := r20Rows(t, 5)
	capture := int64(3)
	outcome, err := walkChainBatches(0, "", -1, &capture, r20Loader(rows, -1))
	if err != nil {
		t.Fatal(err)
	}
	if outcome.sequence != 5 || outcome.hash != rows[4].Hash {
		t.Fatalf("outcome = %+v, want sequence=5 hash=%s", outcome, rows[4].Hash)
	}
	if !outcome.captured || outcome.capturedHash != rows[2].Hash {
		t.Fatalf("captured = %v hash=%q, want %s", outcome.captured, outcome.capturedHash, rows[2].Hash)
	}

	zero := int64(0)
	outcome, err = walkChainBatches(0, "", -1, &zero, r20Loader(rows, -1))
	if err != nil {
		t.Fatal(err)
	}
	if !outcome.captured || outcome.capturedHash != "" {
		t.Fatalf("sequence 0 capture = %v %q", outcome.captured, outcome.capturedHash)
	}
}

// R20：全链扫描对篡改、缺号与链头漂移保持严格失败。
func TestR20WalkChainDetectsTamperAndGaps(t *testing.T) {
	rows := r20Rows(t, 4)
	tampered := append([]domain.AuditLog(nil), rows...)
	tampered[1].Target = "rewritten"
	if _, err := walkChainBatches(0, "", -1, nil, r20Loader(tampered, -1)); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("tampered row err = %v, want hash mismatch", err)
	}

	gap := []domain.AuditLog{rows[0], rows[2], rows[3]}
	if _, err := walkChainBatches(0, "", -1, nil, r20Loader(gap, -1)); err == nil || !strings.Contains(err.Error(), "non-linear") {
		t.Fatalf("missing sequence err = %v, want non-linear", err)
	}

	outcome, err := walkChainBatches(0, "", -1, nil, r20Loader(rows[:3], -1))
	if err != nil {
		t.Fatal(err)
	}
	if outcome.sequence == 4 || outcome.hash == rows[3].Hash {
		t.Fatalf("truncated chain outcome = %+v, must not match head 4", outcome)
	}
}

// R20：增量校验从检查点哈希继续，只重算后缀；后缀被改写必须失败。
func TestR20WalkChainIncrementalSuffix(t *testing.T) {
	rows := r20Rows(t, 6)
	outcome, err := walkChainBatches(3, rows[2].Hash, -1, nil, r20Loader(rows, -1))
	if err != nil {
		t.Fatal(err)
	}
	if outcome.sequence != 6 || outcome.hash != rows[5].Hash {
		t.Fatalf("suffix outcome = %+v, want seq=6 hash=%s", outcome, rows[5].Hash)
	}

	tampered := append([]domain.AuditLog(nil), rows...)
	tampered[4].Action = "tampered"
	if _, err := walkChainBatches(3, rows[2].Hash, -1, nil, r20Loader(tampered, -1)); err == nil {
		t.Fatal("tampered suffix must fail incremental verification")
	}

	// 前缀改写但后缀未变时，增量扫描只证明后缀延伸；完整 Verify 仍会失败。
	prefixTampered := append([]domain.AuditLog(nil), rows...)
	prefixTampered[0].Target = "rewritten"
	if _, err := walkChainBatches(3, rows[2].Hash, -1, nil, r20Loader(prefixTampered, -1)); err != nil {
		t.Fatalf("incremental suffix should rely on trusted anchor: %v", err)
	}
	if _, err := walkChainBatches(0, "", -1, nil, r20Loader(prefixTampered, -1)); err == nil {
		t.Fatal("full scan must still detect prefix tampering")
	}

	// 截断后缀时结果序列会落后于链头，由调用方与链头比对拒绝。
	truncated, err := walkChainBatches(3, rows[2].Hash, -1, nil, r20Loader(rows[:5], -1))
	if err != nil {
		t.Fatal(err)
	}
	if truncated.sequence == 6 {
		t.Fatal("truncated suffix must not claim head sequence 6")
	}
}

func TestR20WalkChainPropagatesLoaderError(t *testing.T) {
	boom := errors.New("loader failed")
	_, err := walkChainBatches(0, "", -1, nil, func(int64, int) ([]domain.AuditLog, error) {
		return nil, boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want loader error", err)
	}
}
