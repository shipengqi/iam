package oidc_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
)

// LoadTenantVersion 模拟生产 GormKeyStore 的权威版本：包含 revoked 行与状态，
// 因此新增、retire、revoke、删除都会改变版本。
func (s *memLifecycleKeyStore) LoadTenantVersion(_ context.Context, tenantID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var recs []oidc.KeyRecord
	for _, rec := range s.records {
		if rec.TenantID == tenantID {
			recs = append(recs, rec)
		}
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].Kid < recs[j].Kid })
	var b strings.Builder
	for _, rec := range recs {
		fmt.Fprintf(&b, "%s|%s|%d;", rec.Kid, rec.Status, rec.Version)
	}
	return b.String(), nil
}

// legacyKeyStore 只暴露基础 KeyStore 方法，验证不支持 KeyVersionStore 的
// 持久化实现也能通过回库快照发现轮换与吊销（兼容旧 adapter 与测试替身）。
type legacyKeyStore struct{ inner *memLifecycleKeyStore }

func (s legacyKeyStore) LoadAll(ctx context.Context) ([]oidc.KeyRecord, error) {
	return s.inner.LoadAll(ctx)
}
func (s legacyKeyStore) LoadTenant(ctx context.Context, tenantID string) ([]oidc.KeyRecord, error) {
	return s.inner.LoadTenant(ctx, tenantID)
}
func (s legacyKeyStore) Save(ctx context.Context, rec oidc.KeyRecord, pem string) error {
	return s.inner.Save(ctx, rec, pem)
}
func (s legacyKeyStore) RetireOthers(ctx context.Context, tenantID, keep string) error {
	return s.inner.RetireOthers(ctx, tenantID, keep)
}

// failingKeyStore 在 fail 置位后模拟权威版本/密钥读取故障。
type failingKeyStore struct {
	inner *memLifecycleKeyStore
	fail  atomic.Bool
}

func (s *failingKeyStore) LoadAll(ctx context.Context) ([]oidc.KeyRecord, error) {
	if s.fail.Load() {
		return nil, errors.New("db down")
	}
	return s.inner.LoadAll(ctx)
}
func (s *failingKeyStore) LoadTenant(ctx context.Context, tenantID string) ([]oidc.KeyRecord, error) {
	if s.fail.Load() {
		return nil, errors.New("db down")
	}
	return s.inner.LoadTenant(ctx, tenantID)
}
func (s *failingKeyStore) Save(ctx context.Context, rec oidc.KeyRecord, pem string) error {
	if s.fail.Load() {
		return errors.New("db down")
	}
	return s.inner.Save(ctx, rec, pem)
}
func (s *failingKeyStore) RetireOthers(ctx context.Context, tenantID, keep string) error {
	if s.fail.Load() {
		return errors.New("db down")
	}
	return s.inner.RetireOthers(ctx, tenantID, keep)
}
func (s *failingKeyStore) Rotate(ctx context.Context, tenantID string, rec oidc.KeyRecord, pem string) error {
	if s.fail.Load() {
		return errors.New("db down")
	}
	return s.inner.Rotate(ctx, tenantID, rec, pem)
}
func (s *failingKeyStore) Revoke(ctx context.Context, tenantID, kid string) error {
	if s.fail.Load() {
		return errors.New("db down")
	}
	return s.inner.Revoke(ctx, tenantID, kid)
}
func (s *failingKeyStore) DeleteRetiredBefore(ctx context.Context, tenantID string, cutoff time.Time) (int64, error) {
	if s.fail.Load() {
		return 0, errors.New("db down")
	}
	return s.inner.DeleteRetiredBefore(ctx, tenantID, cutoff)
}
func (s *failingKeyStore) LoadTenantVersion(ctx context.Context, tenantID string) (string, error) {
	if s.fail.Load() {
		return "", errors.New("db down")
	}
	return s.inner.LoadTenantVersion(ctx, tenantID)
}

func tokenKid(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token parts = %d", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header struct {
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		t.Fatal(err)
	}
	return header.Kid
}

func containsKid(kids []string, want string) bool {
	for _, kid := range kids {
		if kid == want {
			return true
		}
	}
	return false
}

// TestR16KeyLifecycleConvergesAcrossInstances 验证双实例共享权威存储时，不依赖
// 任何失效消息：A 轮换/吊销/清理后，B 的签发、验签和 JWKS 在下一次操作前
// 都按主库版本收敛，已吊销/清理的密钥不再被接受或输出。
func TestR16KeyLifecycleConvergesAcrossInstances(t *testing.T) {
	ctx := context.Background()
	issuer := "https://auth.example.com"
	store := newMemLifecycleKeyStore()
	gate := oidc.NewTestGate(nil, nil, nil, "")
	a := oidc.NewKeyManagerWithStore(issuer, gate, store, "app")
	b := oidc.NewKeyManagerWithStore(issuer, gate, store, "app")

	if err := a.EnsureTenantKey(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	key1, _, err := a.CurrentKey("t1")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.EnsureTenantKey(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	token1, err := a.SignWithContext(ctx, oidc.TokenClaims{TenantID: "t1", Subject: "u1", Audience: "app"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := tokenKid(t, token1); got != key1 {
		t.Fatalf("token1 kid = %s, want %s", got, key1)
	}
	if _, err := b.VerifyAccessToken(ctx, token1, "app"); err != nil {
		t.Fatalf("B must verify A token: %v", err)
	}

	// 1. A 轮换：B 没有收到任何通知，下一次签发改用新 active，JWKS 同时含新旧 key。
	key2, err := a.RotateKey(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	token2, err := b.SignWithContext(ctx, oidc.TokenClaims{TenantID: "t1", Subject: "u1", Audience: "app"}, time.Hour)
	if err != nil {
		t.Fatalf("B sign after A rotate: %v", err)
	}
	if got := tokenKid(t, token2); got != key2 {
		t.Fatalf("B signed with kid %s, want rotated active %s", got, key2)
	}
	kids := lifecycleJwksKids(t, b, "t1")
	if !containsKid(kids, key1) || !containsKid(kids, key2) {
		t.Fatalf("B jwks after rotate = %v, want both %s and %s", kids, key1, key2)
	}
	if _, err := b.VerifyAccessToken(ctx, token1, "app"); err != nil {
		t.Fatalf("retired key must verify historical token during grace: %v", err)
	}

	// 2. A 应急吊销当前 active key2：自动轮换 key3；B 必须拒绝 key2 签名并改用 key3。
	if err := a.RevokeKey(ctx, "t1", key2); err != nil {
		t.Fatal(err)
	}
	if _, err := b.VerifyAccessToken(ctx, token2, "app"); err == nil {
		t.Fatal("B must reject token signed by revoked key")
	}
	kids = lifecycleJwksKids(t, b, "t1")
	if containsKid(kids, key2) {
		t.Fatalf("B jwks after revoke still exposes revoked key %s: %v", key2, kids)
	}
	token3, err := b.SignWithContext(ctx, oidc.TokenClaims{TenantID: "t1", Subject: "u1", Audience: "app"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key3 := tokenKid(t, token3)
	if key3 == key2 || key3 == key1 {
		t.Fatalf("B signed with unexpected kid %s after revocation", key3)
	}
	if _, err := b.VerifyAccessToken(ctx, token3, "app"); err != nil {
		t.Fatalf("B must verify replacement key token: %v", err)
	}

	// 3. A 吊销非当前旧 key1：B 对旧 token 的验签立即失败。
	if err := a.RevokeKey(ctx, "t1", key1); err != nil {
		t.Fatal(err)
	}
	if _, err := b.VerifyAccessToken(ctx, token1, "app"); err == nil {
		t.Fatal("B must reject token signed by revoked retired key")
	}
	if kids := lifecycleJwksKids(t, b, "t1"); containsKid(kids, key1) {
		t.Fatalf("B jwks after revoking retired key still exposes %s: %v", key1, kids)
	}

	// 4. A 清理过期的 retired key：B 的 JWKS 与验签同步移除，不再接受该 key。
	key4, err := a.RotateKey(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	token4, err := a.SignWithContext(ctx, oidc.TokenClaims{TenantID: "t1", Subject: "u1", Audience: "app"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := tokenKid(t, token4); got != key4 {
		t.Fatalf("token4 kid = %s, want %s", got, key4)
	}
	// 把 key3 的 retired 时间拨早，使 A 的清理命中它。
	store.mu.Lock()
	rec3 := store.records[key3]
	rec3.UpdatedAt = time.Now().UTC().Add(-48 * time.Hour)
	store.records[key3] = rec3
	store.mu.Unlock()
	if pruned, err := a.PruneExpiredKeys(ctx, "t1", 24*time.Hour); err != nil || pruned != 1 {
		t.Fatalf("PruneExpiredKeys = (%d, %v), want (1, nil)", pruned, err)
	}
	if _, err := b.VerifyAccessToken(ctx, token3, "app"); err == nil {
		t.Fatal("B must reject token signed by pruned key")
	}
	if kids := lifecycleJwksKids(t, b, "t1"); containsKid(kids, key3) {
		t.Fatalf("B jwks after prune still exposes pruned key %s: %v", key3, kids)
	}
	if _, err := b.VerifyAccessToken(ctx, token4, "app"); err != nil {
		t.Fatalf("current key must still verify: %v", err)
	}
}

// TestR16StoreFailureFailsClosed 验证权威版本/密钥读取故障时签发、验签与 JWKS
// 全部失败，不会退回内存里的旧密钥继续工作。
func TestR16StoreFailureFailsClosed(t *testing.T) {
	ctx := context.Background()
	issuer := "https://auth.example.com"
	base := newMemLifecycleKeyStore()
	store := &failingKeyStore{inner: base}
	gate := oidc.NewTestGate(nil, nil, nil, "")
	a := oidc.NewKeyManagerWithStore(issuer, gate, base, "app")
	b := oidc.NewKeyManagerWithStore(issuer, gate, store, "app")

	if err := a.EnsureTenantKey(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	if err := b.EnsureTenantKey(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	token, err := a.SignWithContext(ctx, oidc.TokenClaims{TenantID: "t1", Subject: "u1", Audience: "app"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.VerifyAccessToken(ctx, token, "app"); err != nil {
		t.Fatalf("precondition verify: %v", err)
	}

	store.fail.Store(true)
	if _, err := b.VerifyAccessToken(ctx, token, "app"); err == nil {
		t.Fatal("verify must fail closed when authoritative key state is unavailable")
	}
	if _, err := b.SignWithContext(ctx, oidc.TokenClaims{TenantID: "t1", Subject: "u1", Audience: "app"}, time.Hour); err == nil {
		t.Fatal("sign must fail closed when authoritative key state is unavailable")
	}
	if _, err := b.JWKSWithContext(ctx, "t1"); err == nil {
		t.Fatal("JWKS must fail closed when authoritative key state is unavailable")
	}
	if err := b.EnsureTenantKey(ctx, "t1"); err == nil {
		t.Fatal("EnsureTenantKey must fail closed when authoritative key state is unavailable")
	}
}

// TestR16LegacyKeyStoreAlsoConverges 验证未实现 KeyVersionStore 的存储仍通过
// 回库快照指纹发现轮换与吊销，不因缺少版本接口而继续使用旧密钥。
func TestR16LegacyKeyStoreAlsoConverges(t *testing.T) {
	ctx := context.Background()
	issuer := "https://auth.example.com"
	inner := newMemLifecycleKeyStore()
	store := legacyKeyStore{inner: inner}
	gate := oidc.NewTestGate(nil, nil, nil, "")
	a := oidc.NewKeyManagerWithStore(issuer, gate, store, "app")
	b := oidc.NewKeyManagerWithStore(issuer, gate, store, "app")

	if err := a.EnsureTenantKey(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	if err := b.EnsureTenantKey(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	token1, err := a.SignWithContext(ctx, oidc.TokenClaims{TenantID: "t1", Subject: "u1", Audience: "app"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.VerifyAccessToken(ctx, token1, "app"); err != nil {
		t.Fatal(err)
	}
	key2, err := a.RotateKey(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	token2, err := b.SignWithContext(ctx, oidc.TokenClaims{TenantID: "t1", Subject: "u1", Audience: "app"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := tokenKid(t, token2); got != key2 {
		t.Fatalf("B signed with %s, want %s", got, key2)
	}
	if err := a.RevokeKey(ctx, "t1", key2); err != nil {
		t.Fatal(err)
	}
	if _, err := b.VerifyAccessToken(ctx, token2, "app"); err == nil {
		t.Fatal("B must reject revoked key without KeyVersionStore")
	}
}
