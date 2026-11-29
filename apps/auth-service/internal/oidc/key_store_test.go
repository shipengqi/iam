package oidc_test

import (
	"context"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
)

// memKeyStore 是 KeyStore 的内存替身，模拟 DB 的持久化语义。
type memKeyStore struct {
	records []oidc.KeyRecord
	private map[string]string
}

func (m *memKeyStore) LoadAll(context.Context) ([]oidc.KeyRecord, error) {
	out := make([]oidc.KeyRecord, len(m.records))
	copy(out, m.records)
	return out, nil
}

func (m *memKeyStore) Save(_ context.Context, rec oidc.KeyRecord, privatePEM string) error {
	if m.private == nil {
		m.private = map[string]string{}
	}
	for i, r := range m.records {
		if r.Kid == rec.Kid {
			m.records[i] = rec
			m.private[rec.Kid] = privatePEM
			return nil
		}
	}
	m.records = append(m.records, rec)
	m.private[rec.Kid] = privatePEM
	return nil
}

func (m *memKeyStore) RetireOthers(_ context.Context, keepKid string) error {
	for i := range m.records {
		if m.records[i].Kid != keepKid {
			m.records[i].Status = "retired"
		}
	}
	return nil
}

func (m *memKeyStore) decrypt(kid string) string { return m.private[kid] }

// TestEnsureActiveKeySharedAcrossInstances 证明两个实例经同一持久化存储
// 拿到同一把 active key：A 签发的 token B 能验签。这是 auth-service 水平扩展前提。
func TestEnsureActiveKeySharedAcrossInstances(t *testing.T) {
	ctx := context.Background()
	store := &memKeyStore{}

	a := oidc.NewKeyManager("https://auth.example.com")
	generated, err := oidc.EnsureActiveKey(ctx, a, store)
	if err != nil || !generated {
		t.Fatalf("first instance ensure = %v / %v, want generated", generated, err)
	}
	kidA, _, err := a.CurrentKey()
	if err != nil {
		t.Fatal(err)
	}
	token, err := a.Sign(oidc.TokenClaims{Subject: "u1", Audience: "app"}, 0)
	if err != nil {
		t.Fatal(err)
	}

	// 把 A 持久化的明文 PEM 灌回记录（memStore 不加密，等价于 secret.Decrypt）。
	for i := range store.records {
		store.records[i].PrivatePEM = store.decrypt(store.records[i].Kid)
	}

	b := oidc.NewKeyManager("https://auth.example.com")
	generatedB, err := oidc.EnsureActiveKey(ctx, b, store)
	if err != nil || generatedB {
		t.Fatalf("second instance ensure = %v / %v, want loaded", generatedB, err)
	}
	kidB, _, err := b.CurrentKey()
	if err != nil {
		t.Fatal(err)
	}
	if kidA != kidB {
		t.Fatalf("kid mismatch: A=%s B=%s", kidA, kidB)
	}
	if _, ok := b.GetKey(kidA); !ok {
		t.Fatal("instance B must hold A's public key")
	}
	claims, err := b.VerifyToken(ctx, token)
	if err != nil || claims.Subject != "u1" {
		t.Fatalf("B verify A's token = %+v / %v", claims, err)
	}
}

// TestEnsureActiveKeyIsIdempotent 已存在 active key 时不再生成（重启不轮换）。
func TestEnsureActiveKeyIsIdempotent(t *testing.T) {
	ctx := context.Background()
	store := &memKeyStore{}
	a := oidc.NewKeyManager("issuer")
	if _, err := oidc.EnsureActiveKey(ctx, a, store); err != nil {
		t.Fatal(err)
	}
	kid1, _, _ := a.CurrentKey()
	for i := range store.records {
		store.records[i].PrivatePEM = store.decrypt(store.records[i].Kid)
	}

	b := oidc.NewKeyManager("issuer")
	generated, err := oidc.EnsureActiveKey(ctx, b, store)
	if err != nil || generated {
		t.Fatalf("second ensure = %v / %v, want not generated", generated, err)
	}
	kid2, _, _ := b.CurrentKey()
	if kid1 != kid2 {
		t.Fatalf("key rotated on restart: %s -> %s", kid1, kid2)
	}
}

// TestEnsureActiveKeyRejectsEmptyStoreWithoutGenerate 空存储必须生成，不能无密钥启动。
func TestImportKeysRejectsNoActive(t *testing.T) {
	m := oidc.NewKeyManager("issuer")
	err := m.ImportKeys([]oidc.KeyRecord{{Kid: "k1", PrivatePEM: "not-pem", Status: "active"}})
	if err == nil || !strings.Contains(err.Error(), "invalid private PEM") {
		t.Fatalf("want invalid PEM error, got %v", err)
	}
	if m.HasActiveKey() {
		t.Fatal("failed import must not set active key")
	}
}
