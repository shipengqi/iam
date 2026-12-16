package federation_test

import (
	"errors"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/federation"
)

// CORE-29 回归（真实 schema）：JIT 建号显式写入凭据代际 1，绑定元数据与之一致；
// 同邮箱已存在账号时在事务内拒绝创建（不接管既有账号）。
func TestResolveJITCredentialVersionAndEmailInUse(t *testing.T) {
	gdb, ctx, tid, _ := dbtest.New(t)
	store := db.New(gdb)
	bs := federation.NewBindingStore(store)
	src := federation.Source{
		Namespace: "oidc:https://idp.example.com", ProviderKey: "oidc",
		Subject: "sub-1", VerifiedEmail: true,
	}
	email := "jit-" + tid + "@example.com"
	ident := &domain.FederatedIdentity{Subject: src.Subject, Email: email}
	user, err := bs.Resolve(ctx, tid, src, domain.IdPConfig{JITProvisioning: true}, ident)
	if err != nil {
		t.Fatal(err)
	}
	if user.CredentialVersion != 1 {
		t.Fatalf("CredentialVersion = %d, want 1", user.CredentialVersion)
	}
	var link domain.Identity
	if err := gdb.Where("tenant_id = ? AND user_id = ?", tid, user.ID).First(&link).Error; err != nil {
		t.Fatal(err)
	}
	md, err := federation.DecodeMetadata(link.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	if md.CredentialVersion != 1 || md.BindingMethod != federation.MethodJIT {
		t.Fatalf("metadata = %+v, want credential_version=1 method=%s", md, federation.MethodJIT)
	}

	// 邮箱已被占用：即使新 subject 声明已验证，也不能创建第二个账号。
	other := src
	other.Subject = "sub-2"
	if _, err := bs.Resolve(ctx, tid, other, domain.IdPConfig{JITProvisioning: true},
		&domain.FederatedIdentity{Subject: other.Subject, Email: email}); !errors.Is(err, federation.ErrEmailInUse) {
		t.Fatalf("duplicate email error = %v, want ErrEmailInUse", err)
	}
}
