package onetime_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime/contracttest"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// 本文件放在外部测试包：契约入口位于子包，内部测试包 import 它会成环。

func TestRunCredentialContractOnMemory(t *testing.T) {
	contracttest.RunCredentialContract(t, func(t *testing.T) onetime.Credential {
		return onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)
	})
}

// TestRunCredentialContractOnConflict 证明 ConflictBackend 也是真实 seam：
// 冲突/错误都不需要改领域 adapter 代码即可注入。
func TestRunCredentialContractOnConflict(t *testing.T) {
	contracttest.RunCredentialContract(t, func(t *testing.T) onetime.Credential {
		return onetime.New(onetime.NewConflictBackend(0, nil), onetime.DefaultMaxAttempts)
	})
}

// TestCrossInstanceMemoryContract 用共享 MemoryBackend 跑 C-04。
func TestCrossInstanceMemoryContract(t *testing.T) {
	shared := onetime.NewMemoryBackend()
	contracttest.RunCredentialContract(t, func(t *testing.T) onetime.Credential {
		return onetime.New(shared, onetime.DefaultMaxAttempts)
	}, contracttest.WithCrossInstanceFactory(func(t *testing.T) (onetime.Credential, onetime.Credential) {
		return onetime.New(shared, onetime.DefaultMaxAttempts), onetime.New(shared, onetime.DefaultMaxAttempts)
	}))
}

var errDomainMissing = errors.New("domain: missing")

// TestResolveMapsAllFourOutcomes 守护模块唯一的「四态 → 语义」实现。
func TestResolveMapsAllFourOutcomes(t *testing.T) {
	ctx := context.Background()
	policy := onetime.Policy{NotFound: errDomainMissing, Message: "store temporarily unavailable"}
	boom := errors.New("boom: storage down")

	cases := []struct {
		name string
		cred onetime.Credential
	}{
		{"NotFound", onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)},
		{"Conflict", onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts)},
		{"Unavailable", onetime.New(onetime.NewConflictBackend(0, boom), onetime.DefaultMaxAttempts)},
	}
	for _, tc := range cases {
		var out string
		err := tc.cred.Take(ctx, "k", &out).Resolve(policy)
		switch tc.name {
		case "NotFound":
			contracttest.AssertDomain(t, err, errDomainMissing)
		default:
			contracttest.AssertStateUnavailable(t, err)
			if errors.Is(err, errDomainMissing) {
				t.Fatalf("%s must not degrade to the domain sentinel", tc.name)
			}
		}
	}
}

// TestResolveResponseBodyDoesNotLeakBackendError 注入 Error() 含 DSN/口令的假错误，
// 断言经 response.Fail 写出的原始字节不泄漏底层细节，且 503/STATE_UNAVAILABLE 不变。
func TestResolveResponseBodyDoesNotLeakBackendError(t *testing.T) {
	boom := errors.New("onetime: backend getdel: pgx: host=10.99.0.7 password=hunter2")
	cred := onetime.New(onetime.NewConflictBackend(0, boom), onetime.DefaultMaxAttempts)
	policy := onetime.Policy{NotFound: errDomainMissing, Message: "credential store temporarily unavailable"}

	var out string
	err := cred.Take(context.Background(), "k", &out).Resolve(policy)
	contracttest.AssertStateUnavailable(t, err)

	w := httptest.NewRecorder()
	response.Fail(w, err)
	body := w.Body.Bytes()
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
	for _, secret := range []string{"hunter2", "10.99.0.7", "pgx"} {
		if bytes.Contains(body, []byte(secret)) {
			t.Fatalf("response body leaked %q: %s", secret, body)
		}
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatal(err)
	}
	if env.Error.Code != response.CodeStateUnavailable {
		t.Fatalf("code = %q, want %q; body=%s", env.Error.Code, response.CodeStateUnavailable, body)
	}
	details, ok := env.Error.Details.(map[string]any)
	if !ok {
		t.Fatalf("details = %T", env.Error.Details)
	}
	if details["outcome"] != "Unavailable" || details["reason"] != "backend_unavailable" {
		t.Fatalf("details = %v, want stable classification", details)
	}

	// 冲突重试耗尽同样只写固定分类，不写底层错误文本。
	conflictCred := onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts)
	conflictErr := conflictCred.Take(context.Background(), "k", &out).Resolve(policy)
	contracttest.AssertStateUnavailable(t, conflictErr)
	apiErr := conflictErr.(*response.APIError)
	conflictDetails, ok := apiErr.Details.(map[string]any)
	if !ok || conflictDetails["reason"] != "conflict_exhausted" {
		t.Fatalf("conflict details = %v, want conflict_exhausted", apiErr.Details)
	}
}

// TestResolveConsumedIsNilAndNilSentinelIsBenign 覆盖两条良性分支：
// 消费成功 → nil；NotFound 且未声明哨兵 → nil（调用方看 OK()）。
func TestResolveConsumedIsNilAndNilSentinelIsBenign(t *testing.T) {
	ctx := context.Background()
	benign := onetime.Policy{Message: "store temporarily unavailable"}
	cred := onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)

	if err := cred.Take(ctx, "absent", new(string)).Resolve(benign); err != nil {
		t.Fatalf("benign NotFound = %v, want nil", err)
	}
	if err := cred.Issue(ctx, "present", "v", time.Minute); err != nil {
		t.Fatal(err)
	}
	var out string
	r := cred.Take(ctx, "present", &out)
	if err := r.Resolve(benign); err != nil || !r.OK() || out != "v" {
		t.Fatalf("Consumed = %v/%v, out=%q", err, r, out)
	}
}
