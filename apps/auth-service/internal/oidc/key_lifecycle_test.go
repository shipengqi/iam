package oidc_test

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
)

type memLifecycleKeyStore struct {
	mu      sync.Mutex
	records map[string]oidc.KeyRecord
}

func newMemLifecycleKeyStore() *memLifecycleKeyStore {
	return &memLifecycleKeyStore{records: map[string]oidc.KeyRecord{}}
}

func (s *memLifecycleKeyStore) LoadAll(_ context.Context) ([]oidc.KeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []oidc.KeyRecord
	for _, r := range s.records {
		if r.Status != "revoked" {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *memLifecycleKeyStore) LoadTenant(_ context.Context, tenantID string) ([]oidc.KeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []oidc.KeyRecord
	for _, r := range s.records {
		if r.TenantID == tenantID && r.Status != "revoked" {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *memLifecycleKeyStore) Save(_ context.Context, rec oidc.KeyRecord, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	rec.CreatedAt = now
	rec.UpdatedAt = now
	s.records[rec.Kid] = rec
	return nil
}

func (s *memLifecycleKeyStore) RetireOthers(_ context.Context, tenantID, keepKid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for kid, rec := range s.records {
		if rec.TenantID == tenantID && rec.Status == "active" && kid != keepKid {
			rec.Status = "retired"
			rec.UpdatedAt = now
			s.records[kid] = rec
		}
	}
	return nil
}

func (s *memLifecycleKeyStore) Rotate(ctx context.Context, tenantID string, rec oidc.KeyRecord, enc string) error {
	if err := s.RetireOthers(ctx, tenantID, rec.Kid); err != nil {
		return err
	}
	return s.Save(ctx, rec, enc)
}

func (s *memLifecycleKeyStore) Revoke(_ context.Context, tenantID, kid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.records[kid]; ok && rec.TenantID == tenantID {
		rec.Status = "revoked"
		rec.UpdatedAt = time.Now().UTC()
		s.records[kid] = rec
	}
	return nil
}

func (s *memLifecycleKeyStore) DeleteRetiredBefore(_ context.Context, tenantID string, cutoff time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for kid, rec := range s.records {
		if rec.TenantID == tenantID && rec.Status == "retired" && rec.UpdatedAt.Before(cutoff) {
			delete(s.records, kid)
			n++
		}
	}
	return n, nil
}

func lifecycleJwksKids(t *testing.T, km *oidc.KeyManager, tenantID string) []string {
	t.Helper()
	raw, err := km.JWKS(tenantID)
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	var doc struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	kids := make([]string, 0, len(doc.Keys))
	for _, k := range doc.Keys {
		kids = append(kids, k.Kid)
	}
	return kids
}

func TestKeyManagerRotateRevokeAndPrune(t *testing.T) {
	ctx := context.Background()
	store := newMemLifecycleKeyStore()
	km := oidc.NewKeyManagerWithStore("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""), store)

	// 1. 初始签发生成 key1。
	if err := km.EnsureTenantKey(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	kids1 := lifecycleJwksKids(t, km, "t1")
	if len(kids1) != 1 {
		t.Fatalf("initial kids = %v, want 1", kids1)
	}
	key1 := kids1[0]
	tok1, err := km.SignWithContext(ctx, oidc.TokenClaims{
		TenantID: "t1", Subject: "u1", Audience: "iam-userinfo", Scope: "openid",
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// 2. 轮换生成 key2：JWKS 同时包含 key1 和 key2，旧 token 仍可验签。
	key2, err := km.RotateKey(ctx, "t1")
	if err != nil || key2 == key1 {
		t.Fatalf("RotateKey = (%q, %v), want distinct kid", key2, err)
	}
	if kids2 := lifecycleJwksKids(t, km, "t1"); len(kids2) != 2 {
		t.Fatalf("after rotate kids = %v, want 2", kids2)
	}
	if _, err := km.VerifyAccessToken(ctx, tok1, "iam-userinfo"); err != nil {
		t.Fatalf("old token must verify during grace period: %v", err)
	}

	// 3. 把 key1 的 retired 时间拨早并执行 PruneExpiredKeys：key1 消失，只留 key2。
	store.mu.Lock()
	rec1 := store.records[key1]
	rec1.UpdatedAt = time.Now().UTC().Add(-48 * time.Hour)
	store.records[key1] = rec1
	store.mu.Unlock()

	pruned, err := km.PruneExpiredKeys(ctx, "t1", 24*time.Hour)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneExpiredKeys = (%d, %v), want (1, nil)", pruned, err)
	}
	kidsAfterPrune := lifecycleJwksKids(t, km, "t1")
	if len(kidsAfterPrune) != 1 || kidsAfterPrune[0] != key2 {
		t.Fatalf("after prune kids = %v, want [%s]", kidsAfterPrune, key2)
	}

	// 4. 应急吊销当前 active key2：立即剔除并自动轮换出 key3，旧 key2 签名立刻失效。
	tok2, err := km.SignWithContext(ctx, oidc.TokenClaims{
		TenantID: "t1", Subject: "u1", Audience: "iam-userinfo", Scope: "openid",
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := km.RevokeKey(ctx, "t1", key2); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	if _, err := km.VerifyAccessToken(ctx, tok2, "iam-userinfo"); err == nil {
		t.Fatal("token signed by revoked key must fail verification")
	}
	kidsAfterRevoke := lifecycleJwksKids(t, km, "t1")
	if len(kidsAfterRevoke) != 1 || kidsAfterRevoke[0] == key2 {
		t.Fatalf("after revoking active key, expected fresh key3 in JWKS, got %v", kidsAfterRevoke)
	}
}
