package federation

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

func validSource() Source {
	return Source{Namespace: "oidc:https://idp.example.com", ProviderKey: "oidc", Subject: "sub-1"}
}

// CORE-29 回归：BindingStore 必须在边界走 db.BindTenant，声明租户不能覆盖
// 可信 context 中已有的不同租户，系统调用 context 也不能承载租户级操作。
func TestBindingStoreRejectsTenantMismatchBeforeQuery(t *testing.T) {
	bs := NewBindingStore(db.New(nil))
	other := domain.WithTenant(context.Background(), "t2")
	system := domain.WithSystemCall(context.Background())

	if _, err := bs.Resolve(other, "t1", validSource(), domain.IdPConfig{}, nil); !errors.Is(err, db.ErrTenantMismatch) {
		t.Fatalf("Resolve mismatch = %v, want ErrTenantMismatch", err)
	}
	if _, err := bs.Resolve(system, "t1", validSource(), domain.IdPConfig{}, nil); !errors.Is(err, db.ErrTenantContextMissing) {
		t.Fatalf("Resolve system ctx = %v, want ErrTenantContextMissing", err)
	}
	if _, err := bs.Resolve(context.Background(), "", validSource(), domain.IdPConfig{}, nil); !errors.Is(err, db.ErrTenantContextMissing) {
		t.Fatalf("Resolve empty tenant = %v, want ErrTenantContextMissing", err)
	}
	if err := bs.Bind(other, "t1", "u1", validSource(), nil, Evidence{}); !errors.Is(err, db.ErrTenantMismatch) {
		t.Fatalf("Bind mismatch = %v, want ErrTenantMismatch", err)
	}
	if err := bs.Prebind(other, "t1", "actor", "u1", validSource(), nil); !errors.Is(err, db.ErrTenantMismatch) {
		t.Fatalf("Prebind mismatch = %v, want ErrTenantMismatch", err)
	}
	if err := bs.Unbind(other, "t1", "u1", "oidc", "ns", Evidence{}); !errors.Is(err, db.ErrTenantMismatch) {
		t.Fatalf("Unbind mismatch = %v, want ErrTenantMismatch", err)
	}
}

// CORE-29 回归：JIT 新建用户必须显式带 CredentialVersion=1，写进绑定的
// 证据才满足近期认证对凭据代际 > 0 的要求。
func TestCreateUserSetsCredentialVersionOne(t *testing.T) {
	src := validSource()
	ident := &domain.FederatedIdentity{Subject: "sub-1", Email: "Alice@Example.com"}
	user := newJITUser("t1", src, ident, bytes.Repeat([]byte{1}, 32), time.Now().UTC())
	if user.CredentialVersion != 1 {
		t.Fatalf("CredentialVersion = %d, want 1", user.CredentialVersion)
	}
	raw, err := encodeMetadata(src, ident, Evidence{CredentialVersion: user.CredentialVersion, Method: MethodJIT})
	if err != nil {
		t.Fatal(err)
	}
	md, err := DecodeMetadata(raw)
	if err != nil {
		t.Fatal(err)
	}
	if md.CredentialVersion != 1 {
		t.Fatalf("metadata credential_version = %d, want 1", md.CredentialVersion)
	}
}
