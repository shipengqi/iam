package webauthn

import (
	lib "github.com/go-webauthn/webauthn/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"testing"
)

func TestB1WebAuthnCredentialLifecycle(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := NewGormCredentialStore(db.New(gdb))
	first := lib.Credential{ID: []byte("first-fixture-key"), PublicKey: []byte("public-fixture-material")}
	second := lib.Credential{ID: []byte("second-fixture-key"), PublicKey: []byte("public-fixture-material")}
	if err := store.Save(ctx, tid, uid, &first); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, tid, uid, &second); err != nil {
		t.Fatal(err)
	}
	rows, err := store.List(ctx, tid, uid)
	if err != nil || len(rows) != 2 {
		t.Fatal("confirmed credentials not usable")
	}
	var user domain.User
	if err := gdb.First(&user, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if user.MFARequired || !user.MFAEnabled {
		t.Fatal("factor availability changed user requirements")
	}
	if err := gdb.Model(&domain.User{}).Where("id = ?", uid).Update("mfa_required", true).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(ctx, tid, uid, first.ID); err != nil {
		t.Fatal(err)
	}
	rows, err = store.List(ctx, tid, uid)
	if err != nil || len(rows) != 1 {
		t.Fatal("revoked credential still usable")
	}
	var record domain.WebAuthnCredential
	if err := gdb.Where("tenant_id = ? AND credential_id = ?", tid, first.ID).First(&record).Error; err != nil {
		t.Fatal("credential history removed")
	}
	var factor domain.Authenticator
	if err := gdb.First(&factor, "id = ?", record.AuthenticatorID).Error; err != nil {
		t.Fatal(err)
	}
	if factor.Status != domain.AuthenticatorRevoked || factor.RevokedAt == nil {
		t.Fatal("factor revocation not persisted")
	}
	if err := store.Delete(ctx, tid, uid, first.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(ctx, tid, uid, second.ID); err != nil {
		t.Fatal(err)
	}
	if err := gdb.First(&user, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if !user.MFARequired || user.MFAEnabled {
		t.Fatal("last factor removal lowered requirement")
	}
	if err := store.Save(domain.WithTenant(ctx, "wrong-tenant"), tid, uid, &first); err == nil {
		t.Fatal("conflicting tenant accepted")
	}
}
