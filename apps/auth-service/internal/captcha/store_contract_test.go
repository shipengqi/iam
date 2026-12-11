package captcha

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime/contracttest"
)

// 本文件测的是 adapter 的四态领域映射，而不是裸 Credential：
// NotFound → 空结果,nil；Consumed → 返回固化的 scope 与答案；
// Conflict/Unavailable → 503。
func TestStoreTakeFourStateMapping(t *testing.T) {
	ctx := context.Background()
	mem := NewStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))

	scope, answer, err := mem.Take(ctx, "absent")
	if scope != (Scope{}) || answer != "" || err != nil {
		t.Fatalf("absent captcha = %+v/%q/%v", scope, answer, err)
	}

	imageScope := Scope{TenantID: "t_1", Kind: KindImage}
	if err := mem.Save(ctx, "id1", imageScope, "abcd", time.Minute); err != nil {
		t.Fatal(err)
	}
	scope, answer, err = mem.Take(ctx, "id1")
	if scope != imageScope || answer != "abcd" || err != nil {
		t.Fatalf("take = %+v/%q/%v", scope, answer, err)
	}
	// 一次性消费，重放回到 NotFound。
	if scope, _, _ = mem.Take(ctx, "id1"); scope != (Scope{}) {
		t.Fatal("captcha replay must return not-found")
	}

	behaviorScope := Scope{TenantID: "t_2", Kind: KindBehavior, Behavior: BehaviorSlide}
	if err := mem.Save(ctx, "id2", behaviorScope, `{"x":1}`, time.Minute); err != nil {
		t.Fatal(err)
	}
	scope, answer, err = mem.Take(ctx, "id2")
	if scope != behaviorScope || answer != `{"x":1}` || err != nil {
		t.Fatalf("scope must survive round trip: %+v/%q/%v", scope, answer, err)
	}
}

// 绑定必须自洽才能落库：缺子类型的行为挑战、带子类型的图像挑战都是
// 写入口的程序员错误，必须在 Save 期就暴露，而不是等到校验期静默拒绝。
func TestStoreSaveRejectsIncoherentScope(t *testing.T) {
	ctx := context.Background()
	mem := NewStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
	for name, scope := range map[string]Scope{
		"behavior without subtype": {Kind: KindBehavior},
		"image with subtype":       {Kind: KindImage, Behavior: BehaviorSlide},
		"unknown kind":             {Kind: Kind("video")},
	} {
		if err := mem.Save(ctx, "id", scope, "answer", time.Minute); err == nil {
			t.Fatalf("%s: Save must reject %+v", name, scope)
		}
	}
}

func TestStoreTakeSystemErrorsAre503(t *testing.T) {
	ctx := context.Background()
	stores := map[string]Store{
		"conflict":    NewStore(onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts)),
		"unavailable": NewStore(onetime.New(onetime.NewConflictBackend(0, errors.New("redis down")), onetime.DefaultMaxAttempts)),
	}
	for name, store := range stores {
		scope, answer, err := store.Take(ctx, "id")
		if scope != (Scope{}) || answer != "" {
			t.Fatalf("%s Take = %+v/%q", name, scope, answer)
		}
		contracttest.AssertStateUnavailable(t, err)
	}
}
