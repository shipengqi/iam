package oidc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime/contracttest"
)

// 本文件测 adapter 的四态领域映射，而不是裸 Credential。

func TestOIDCCodeStoreFourStateMapping(t *testing.T) {
	ctx := context.Background()
	shared := onetime.NewMemoryBackend()
	codes := NewCodeStore(onetime.New(shared, onetime.DefaultMaxAttempts))

	// NotFound：不存在的码。
	if _, _, err := codes.Consume(ctx, "absent"); err != ErrCodeNotFound {
		t.Fatalf("absent code = %v, want ErrCodeNotFound", err)
	}

	// Consumed：跨实例只能成功一次；重放回到 NotFound。
	other := NewCodeStore(onetime.New(shared, onetime.DefaultMaxAttempts))
	req := AuthRequest{ClientID: "app1", RedirectURI: "https://app/cb", TenantID: "t1"}
	if err := codes.Save(ctx, "code1", req, "u1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if gotReq, gotUser, err := other.Consume(ctx, "code1"); err != nil || gotUser != "u1" || gotReq.ClientID != "app1" {
		t.Fatalf("consume = %+v/%q/%v", gotReq, gotUser, err)
	}
	if _, _, err := codes.Consume(ctx, "code1"); err != ErrCodeNotFound {
		t.Fatalf("replayed code = %v, want ErrCodeNotFound", err)
	}
}

func TestOIDCCodeStoreSystemErrorsAre503(t *testing.T) {
	ctx := context.Background()
	stores := map[string]*RedisCodeStore{
		"conflict":    NewCodeStore(onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts)),
		"unavailable": NewCodeStore(onetime.New(onetime.NewConflictBackend(0, errors.New("redis down")), onetime.DefaultMaxAttempts)),
	}
	for name, store := range stores {
		_, _, err := store.Consume(ctx, "code1")
		contracttest.AssertStateUnavailable(t, err)
		if errors.Is(err, ErrCodeNotFound) {
			t.Fatalf("%s must not degrade to ErrCodeNotFound", name)
		}
	}
}

func TestOIDCRefreshStoreFourStateMapping(t *testing.T) {
	ctx := context.Background()

	// Consumed：完整轮换一次。
	refresh := NewMemoryRefreshStore()
	if err := refresh.Save(ctx, "tok1", "u1", "t1", "app1", "s1", 0, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}
	newToken, userID, _, _, _, _, _, err := refresh.Rotate(ctx, "tok1")
	if err != nil || newToken == "" || userID != "u1" {
		t.Fatalf("rotate = %q/%q/%v", newToken, userID, err)
	}

	// NotFound：未知 token 是领域错误，不是 503。
	missing := NewRefreshStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts), nil, nil)
	if _, _, _, _, _, _, _, err := missing.Rotate(ctx, "absent"); !errors.Is(err, errRefreshTokenNotFound) {
		t.Fatalf("absent refresh token = %v, want errRefreshTokenNotFound", err)
	}
}

func TestOIDCRefreshStoreSystemErrorsAre503(t *testing.T) {
	ctx := context.Background()
	stores := map[string]*RedisRefreshStore{
		"conflict":    NewRefreshStore(onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts), nil, nil),
		"unavailable": NewRefreshStore(onetime.New(onetime.NewConflictBackend(0, errors.New("redis down")), onetime.DefaultMaxAttempts), nil, nil),
	}
	for name, store := range stores {
		_, _, _, _, _, _, _, err := store.Rotate(ctx, "tok1")
		contracttest.AssertStateUnavailable(t, err)
		if errors.Is(err, errRefreshTokenNotFound) {
			t.Fatalf("%s must not degrade to not-found", name)
		}
	}
}
