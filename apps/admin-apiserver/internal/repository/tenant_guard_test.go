package repository_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// 实体自带租户只用于写入值校验：与 ctx 不一致必须拒绝，不能被当作查询/写入的租户来源。
func TestRepositoryRejectsEntityTenantOutsideContext(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "tenant-A")
	store, _ := newRecordingStore(t, 1)

	users := repository.NewGormUserRepository(store)
	if err := users.Create(ctx, &domain.User{ID: "u1", TenantID: "tenant-B"}); !errors.Is(err, repository.ErrTenantMismatch) {
		t.Fatalf("create with foreign entity tenant = %v, want ErrTenantMismatch", err)
	}
	if err := users.Update(ctx, &domain.User{ID: "u1", TenantID: "tenant-B"}); !errors.Is(err, repository.ErrTenantMismatch) {
		t.Fatalf("update with foreign entity tenant = %v, want ErrTenantMismatch", err)
	}

	tokens := repository.NewGormSCIMTokenRepository(store)
	if err := tokens.Create(ctx, &domain.SCIMToken{ID: "t1", TenantID: "tenant-B"}); !errors.Is(err, repository.ErrTenantMismatch) {
		t.Fatalf("token create with foreign entity tenant = %v, want ErrTenantMismatch", err)
	}
}

// 缺少租户上下文时，仓储必须在触达数据库前 fail-closed。
func TestRepositoryFailsClosedWithoutTenantContext(t *testing.T) {
	ctx := context.Background()
	store, _ := newRecordingStore(t, 1)

	users := repository.NewGormUserRepository(store)
	if _, err := users.List(ctx, 0, 10); !errors.Is(err, db.ErrTenantContextMissing) {
		t.Fatalf("list without tenant context = %v, want ErrTenantContextMissing", err)
	}
	if err := users.Create(ctx, &domain.User{ID: "u1", TenantID: "tenant-A"}); !errors.Is(err, db.ErrTenantContextMissing) {
		t.Fatalf("create without tenant context = %v, want ErrTenantContextMissing", err)
	}
}
