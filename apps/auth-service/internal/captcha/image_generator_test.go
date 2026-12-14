package captcha_test

import (
	"strings"
	"sync"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/mojocn/base64Captcha"
)

// AUTH-19 回归：签发图像挑战不写 base64Captcha 的进程级全局 store。
//
// base64Captcha.Captcha.Generate 会无条件调用 Store.Set；修复前传的是
// DefaultMemStore——一个上限 10240 条的全局 map，全部写入串在同一把 mutex 上，
// 而本包的答案存在自己的 Store（生产 Redis）里，那张表永远不会被读。
// 这里用库自己的读接口验证：签发出来的 id 在全局表里查不到。
func TestImageIssueLeavesNoGlobalStoreEntry(t *testing.T) {
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)
	ctx := tenantCtx("t_a")

	for i := 0; i < 8; i++ {
		ch, err := gate.Issue(ctx, admitted("image"), captcha.KindImage)
		if err != nil {
			t.Fatal(err)
		}
		if got := base64Captcha.DefaultMemStore.Get(ch.ID, true); got != "" {
			t.Fatalf("challenge %s leaked into base64Captcha.DefaultMemStore: %q", ch.ID, got)
		}
	}
}

// 空 store 不影响答案落库：答案仍由 Store 保存（带签发租户与 TTL），
// Gate.Check 仍按答案校验且大小写不敏感。
func TestImageIssueStoresAnswerInPackageStore(t *testing.T) {
	for _, tc := range []struct {
		difficulty string
		length     int
	}{
		{"low", 4}, {"medium", 5}, {"high", 6},
	} {
		t.Run(tc.difficulty, func(t *testing.T) {
			store := captcha.NewMemoryStore()
			gate := captcha.NewGate(store)
			ctx := tenantCtx("t_a")
			adm := admittedPolicy("image", "", tc.difficulty, 300)

			ch, err := gate.Issue(ctx, adm, captcha.KindImage)
			if err != nil {
				t.Fatal(err)
			}
			if ch.Data == "" || ch.ExpiresIn != 300 {
				t.Fatalf("challenge = %+v", ch)
			}
			scope, answer, err := store.Take(ctx, ch.ID)
			if err != nil {
				t.Fatal(err)
			}
			if scope != imageScope("t_a") {
				t.Fatalf("stored scope = %+v", scope)
			}
			if len(answer) != tc.length {
				t.Fatalf("answer %q length = %d, want %d", answer, len(answer), tc.length)
			}

			rearm(t, store, ch.ID, scope, answer)
			if err := gate.Check(ctx, adm, []captcha.Kind{captcha.KindImage},
				captcha.Input{ID: ch.ID, Text: strings.ToLower(answer)}); err != nil {
				t.Fatalf("correct answer must pass: %v", err)
			}
			// 字符集是 23456789A-Z（不含 0/1），"0000" 不可能是任何答案。
			rearm(t, store, ch.ID, scope, answer)
			if err := gate.Check(ctx, adm, []captcha.Kind{captcha.KindImage},
				captcha.Input{ID: ch.ID, Text: "0000"}); !isValidation(err) {
				t.Fatalf("wrong answer must be CAPTCHA_INVALID, got %v", err)
			}
		})
	}
}

// 并发签发不共享进程内可变状态：ID 唯一、答案各自落在本次 Store 里，
// 且没有一条记录写进 DefaultMemStore（修复前每次签发都要抢那把全局锁）。
func TestImageIssueConcurrentKeepsAnswersIsolated(t *testing.T) {
	const workers, perWorker = 8, 4
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)
	ctx := tenantCtx("t_a")
	adm := admitted("image")

	ids := make(chan string, workers*perWorker)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				ch, err := gate.Issue(ctx, adm, captcha.KindImage)
				if err != nil {
					t.Errorf("issue: %v", err)
					return
				}
				ids <- ch.ID
			}
		}()
	}
	wg.Wait()
	close(ids)

	seen := make(map[string]bool, workers*perWorker)
	for id := range ids {
		if seen[id] {
			t.Fatalf("duplicate challenge id %s", id)
		}
		seen[id] = true
		if got := base64Captcha.DefaultMemStore.Get(id, true); got != "" {
			t.Fatalf("challenge %s leaked into base64Captcha.DefaultMemStore", id)
		}
		scope, answer, err := store.Take(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if scope != imageScope("t_a") || answer == "" {
			t.Fatalf("%s: scope=%+v answer=%q", id, scope, answer)
		}
	}
	if len(seen) != workers*perWorker {
		t.Fatalf("issued %d challenges, want %d", len(seen), workers*perWorker)
	}
}
