package oidc_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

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

func (m *memKeyStore) LoadTenant(_ context.Context, tenantID string) ([]oidc.KeyRecord, error) {
	var out []oidc.KeyRecord
	for _, r := range m.records {
		if r.TenantID == tenantID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *memKeyStore) RetireOthers(_ context.Context, tenantID, keepKid string) error {
	for i := range m.records {
		if m.records[i].TenantID == tenantID && m.records[i].Kid != keepKid {
			m.records[i].Status = "retired"
		}
	}
	return nil
}

func (m *memKeyStore) decrypt(kid string) string { return m.private[kid] }

// failingSaveKeyStore 模拟并发启动时 active 唯一键冲突。
type failingSaveKeyStore struct {
	memKeyStore
	err error
}

func (s *failingSaveKeyStore) Save(ctx context.Context, rec oidc.KeyRecord, privatePEM string) error {
	return s.err
}

// TestEnsureActiveKeyFailsFastOnConflict 守护竞争语义：active key 写入失败必须
// 终止启动并给出「重启重载」提示，不能让实例用本地生成的 key 继续签发 token。
func TestEnsureActiveKeyFailsFastOnConflict(t *testing.T) {
	store := &failingSaveKeyStore{err: errors.New("duplicate key value violates unique constraint")}
	km := oidc.NewKeyManager("issuer", oidc.NewTestGate(nil, nil, nil, ""))
	generated, err := oidc.EnsureActiveKey(context.Background(), km, store)
	if generated != 0 || err == nil || !strings.Contains(err.Error(), "active-key race") {
		t.Fatalf("conflict must fail fast with reload hint: generated=%v err=%v", generated, err)
	}
}

// TestVerifyTokenRejectsForeignIssuer 证明验签除签名外还绑定 iss：
// 同一把共享密钥签出的 token，不能被另一个 issuer 的 KeyManager 接受。
func TestVerifyTokenRejectsForeignIssuer(t *testing.T) {
	ctx := context.Background()
	store := &memKeyStore{}
	a := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := oidc.EnsureActiveKey(ctx, a, store); err != nil {
		t.Fatal(err)
	}
	token, err := a.Sign(oidc.TokenClaims{Subject: "u1", Audience: "app"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for i := range store.records {
		store.records[i].PrivatePEM = store.decrypt(store.records[i].Kid)
	}

	foreign := oidc.NewKeyManager("https://other.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := oidc.EnsureActiveKey(ctx, foreign, store); err != nil {
		t.Fatal(err)
	}
	if _, err := foreign.VerifyToken(ctx, token); err == nil {
		t.Fatal("foreign issuer must be rejected")
	}

	same := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := oidc.EnsureActiveKey(ctx, same, store); err != nil {
		t.Fatal(err)
	}
	if _, err := same.VerifyToken(ctx, token); err != nil {
		t.Fatalf("same issuer must still verify: %v", err)
	}
}

// TestEnsureActiveKeySharedAcrossInstances 证明两个实例经同一持久化存储
// 拿到同一把 active key：A 签发的 token B 能验签。这是 auth-service 水平扩展前提。
func TestEnsureActiveKeySharedAcrossInstances(t *testing.T) {
	ctx := context.Background()
	store := &memKeyStore{}

	a := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	generated, err := oidc.EnsureActiveKey(ctx, a, store)
	if err != nil || generated == 0 {
		t.Fatalf("first instance ensure = %v / %v, want generated", generated, err)
	}
	kidA, _, err := a.CurrentKey("")
	if err != nil {
		t.Fatal(err)
	}
	token, err := a.Sign(oidc.TokenClaims{Subject: "u1", Audience: "app"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// 把 A 持久化的明文 PEM 灌回记录（memStore 不加密，等价于 secret.Decrypt）。
	for i := range store.records {
		store.records[i].PrivatePEM = store.decrypt(store.records[i].Kid)
	}

	b := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	generatedB, err := oidc.EnsureActiveKey(ctx, b, store)
	if err != nil || generatedB != 0 {
		t.Fatalf("second instance ensure = %v / %v, want loaded", generatedB, err)
	}
	kidB, _, err := b.CurrentKey("")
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
	a := oidc.NewKeyManager("issuer", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := oidc.EnsureActiveKey(ctx, a, store); err != nil {
		t.Fatal(err)
	}
	kid1, _, _ := a.CurrentKey("")
	for i := range store.records {
		store.records[i].PrivatePEM = store.decrypt(store.records[i].Kid)
	}

	b := oidc.NewKeyManager("issuer", oidc.NewTestGate(nil, nil, nil, ""))
	generated, err := oidc.EnsureActiveKey(ctx, b, store)
	if err != nil || generated != 0 {
		t.Fatalf("second ensure = %v / %v, want not generated", generated, err)
	}
	kid2, _, _ := b.CurrentKey("")
	if kid1 != kid2 {
		t.Fatalf("key rotated on restart: %s -> %s", kid1, kid2)
	}
}

// TestEnsureActiveKeyRejectsEmptyStoreWithoutGenerate 空存储必须生成，不能无密钥启动。
func TestImportKeysRejectsNoActive(t *testing.T) {
	m := oidc.NewKeyManager("issuer", oidc.NewTestGate(nil, nil, nil, ""))
	err := m.ImportKeys([]oidc.KeyRecord{{Kid: "k1", PrivatePEM: "not-pem", Status: "active"}})
	if err == nil || !strings.Contains(err.Error(), "invalid private PEM") {
		t.Fatalf("want invalid PEM error, got %v", err)
	}
	if m.HasActiveKey("") {
		t.Fatal("failed import must not set active key")
	}
}
