package oidc_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
)

// raceKeyStore 模拟「本实例落库失败、库里已有别的副本写入的 active key」。
// hideFor 表示前 N 次 LoadTenant 故意看不到胜出者的记录，复现「读到空 → 生成
// → 唯一索引冲突」的真实竞争窗口；否则 EnsureTenantKey 会在第一步就载入成功，
// 冲突分支根本走不到。
type raceKeyStore struct {
	winner  []oidc.KeyRecord
	hideFor int
	loads   int
	saves   int
	saveErr error
}

func (s *raceKeyStore) LoadAll(context.Context) ([]oidc.KeyRecord, error) {
	return s.winner, nil
}

func (s *raceKeyStore) LoadTenant(_ context.Context, tenantID string) ([]oidc.KeyRecord, error) {
	s.loads++
	if s.loads <= s.hideFor {
		return nil, nil
	}
	var out []oidc.KeyRecord
	for _, rec := range s.winner {
		if rec.TenantID == tenantID {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (s *raceKeyStore) Save(context.Context, oidc.KeyRecord, string) error {
	s.saves++
	if s.saveErr == nil {
		return errors.New(`duplicate key value violates unique constraint "uq_jwks_tenant_active"`)
	}
	return s.saveErr
}

func (s *raceKeyStore) RetireOthers(context.Context, string, string) error { return nil }

func jwksKids(t *testing.T, data []byte) []string {
	t.Helper()
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		t.Fatalf("decode jwks: %v", err)
	}
	kids := make([]string, 0, len(set.Keys))
	for _, k := range set.Keys {
		kids = append(kids, k.Kid)
	}
	return kids
}

// TestEnsureTenantKeyKeepsUnpersistedKeyOutOfMemory 守护 AUTH-11 第 1 点：
// Save 失败时，生成的 key 不能留在内存环里继续签发。
// 旧实现先 GenerateKey 再 Save，失败后 m.rings 仍持有并选中这把只属于本进程的
// key，其他副本既验不过也取不到，形成签名密钥裂脑。
func TestEnsureTenantKeyKeepsUnpersistedKeyOutOfMemory(t *testing.T) {
	ctx := context.Background()
	store := &raceKeyStore{saveErr: errors.New("db is down")}
	km := oidc.NewKeyManagerWithStore("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""), store, "app")

	err := km.EnsureTenantKey(ctx, "t_new")
	if err == nil {
		t.Fatal("persist failure must be reported")
	}
	if store.saves != 1 {
		t.Fatalf("saves = %d, want 1", store.saves)
	}
	if km.HasActiveKey("t_new") {
		t.Fatal("unpersisted key must not become the active signing key")
	}
	if _, _, err := km.CurrentKey("t_new"); err == nil {
		t.Fatal("unpersisted key must not be selectable for signing")
	}
	if _, err := km.JWKS("t_new"); err == nil {
		t.Fatal("unpersisted key must not be published in JWKS")
	}
	if _, err := km.Sign(oidc.TokenClaims{TenantID: "t_new", Subject: "u1", Audience: "app"}, time.Minute); err == nil {
		t.Fatal("signing must fail while no persisted key exists")
	}
}

// TestEnsureTenantKeyAdoptsWinnerOnSaveConflict 守护 AUTH-11 第 1 点的另一半：
// 竞争失败的一方回库重载胜出者的 active key 并继续工作，而不是带着自己的
// 私钥继续签发（也不必重启实例）。
func TestEnsureTenantKeyAdoptsWinnerOnSaveConflict(t *testing.T) {
	ctx := context.Background()
	issuer := "https://auth.example.com"
	gate := oidc.NewTestGate(nil, nil, nil, "")

	// 实例 A 正常持久化 t_race 的 active key。
	shared := &memKeyStore{}
	a := oidc.NewKeyManagerWithStore(issuer, gate, shared, "app")
	if err := a.EnsureTenantKey(ctx, "t_race"); err != nil {
		t.Fatal(err)
	}
	kidA, _, err := a.CurrentKey("t_race")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := a.ExportKey("t_race", kidA)
	if err != nil {
		t.Fatal(err)
	}

	// 实例 B 在自己的读窗口里看不到 A 的 key，落库时撞上唯一索引。
	race := &raceKeyStore{winner: []oidc.KeyRecord{rec}, hideFor: 1}
	b := oidc.NewKeyManagerWithStore(issuer, gate, race, "app")
	if err := b.EnsureTenantKey(ctx, "t_race"); err != nil {
		t.Fatalf("conflict must recover by reloading the winner: %v", err)
	}
	if race.saves != 1 {
		t.Fatalf("saves = %d, want 1 attempt", race.saves)
	}
	kidB, _, err := b.CurrentKey("t_race")
	if err != nil {
		t.Fatal(err)
	}
	if kidB != kidA {
		t.Fatalf("instance B must adopt the winner key: A=%s B=%s", kidA, kidB)
	}
	// B 的环里只能有胜出者那一把：被拒绝的材料从未发布。
	data, err := b.JWKS("t_race")
	if err != nil {
		t.Fatal(err)
	}
	if kids := jwksKids(t, data); len(kids) != 1 || kids[0] != kidA {
		t.Fatalf("B jwks = %v, want only %s", kids, kidA)
	}

	// 两台实例对同一租户的结论一致：A 签、B 验。
	token, err := a.Sign(oidc.TokenClaims{TenantID: "t_race", Subject: "u1", Audience: "app"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := b.VerifyToken(ctx, token)
	if err != nil || claims.Subject != "u1" || claims.TenantID != "t_race" {
		t.Fatalf("B verify A token = %+v / %v", claims, err)
	}
}

// TestVerifyAndJWKSPickUpNewTenantFromStore 守护 AUTH-11 第 2 点：
// 另一副本懒创建的新租户 key，本实例在验签与 JWKS 上都要能回库跟上。
// 旧实现只看内存 m.rings，新租户的 token 会被判成 unknown kid，JWKS 直接 500。
func TestVerifyAndJWKSPickUpNewTenantFromStore(t *testing.T) {
	ctx := context.Background()
	issuer := "https://auth.example.com"
	gate := oidc.NewTestGate(nil, nil, nil, "")
	store := &memKeyStore{}

	a := oidc.NewKeyManagerWithStore(issuer, gate, store, "app")
	if err := a.EnsureTenantKey(ctx, "t_lazy"); err != nil {
		t.Fatal(err)
	}
	kidA, _, err := a.CurrentKey("t_lazy")
	if err != nil {
		t.Fatal(err)
	}
	token, err := a.Sign(oidc.TokenClaims{TenantID: "t_lazy", Subject: "u_new", Audience: "app"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// 实例 B 启动后从未见过 t_lazy（启动列表早于该租户创建）。
	b := oidc.NewKeyManagerWithStore(issuer, gate, store, "app")
	if b.HasTenantKey("t_lazy", kidA) {
		t.Fatal("precondition: B must start without the new tenant key")
	}

	claims, err := b.VerifyToken(ctx, token)
	if err != nil || claims.Subject != "u_new" {
		t.Fatalf("verify after reload = %+v / %v", claims, err)
	}

	// JWKS 同样要能跟上，否则资源端拿 issuer 却取不到公钥。
	c := oidc.NewKeyManagerWithStore(issuer, gate, store, "app")
	data, err := c.JWKSWithContext(ctx, "t_lazy")
	if err != nil {
		t.Fatalf("jwks after reload: %v", err)
	}
	if kids := jwksKids(t, data); len(kids) != 1 || kids[0] != kidA {
		t.Fatalf("jwks = %v, want %s", kids, kidA)
	}
}

// TestJWKSReloadKeepsRetiredKeysUsable 守护重载不要求 active：
// 只有 retired key 的租户仍要能验签历史 token（否则轮换后旧 token 立刻失效）。
func TestJWKSReloadKeepsRetiredKeysUsable(t *testing.T) {
	ctx := context.Background()
	issuer := "https://auth.example.com"
	gate := oidc.NewTestGate(nil, nil, nil, "")
	store := &memKeyStore{}

	a := oidc.NewKeyManagerWithStore(issuer, gate, store, "app")
	if err := a.EnsureTenantKey(ctx, "t_old"); err != nil {
		t.Fatal(err)
	}
	kid, _, err := a.CurrentKey("t_old")
	if err != nil {
		t.Fatal(err)
	}
	token, err := a.Sign(oidc.TokenClaims{TenantID: "t_old", Subject: "u_old", Audience: "app"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for i := range store.records {
		if store.records[i].Kid == kid {
			store.records[i].Status = "retired"
		}
	}

	b := oidc.NewKeyManagerWithStore(issuer, gate, store, "app")
	if _, err := b.VerifyToken(ctx, token); err != nil {
		t.Fatalf("retired key must still verify historical tokens: %v", err)
	}
}

// TestEnsureActiveKeyInitializesSystemRingWithTenantList 守护 AUTH-11 第 3 点：
// 传入租户列表时也必须准备系统环（空串），否则根 issuer 的
// GET /oauth2/jwks 因没有 "" 环而 500。
func TestEnsureActiveKeyInitializesSystemRingWithTenantList(t *testing.T) {
	ctx := context.Background()
	store := &memKeyStore{}
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""), "app")

	generated, err := oidc.EnsureActiveKey(ctx, km, store, "t_a", "t_b")
	if err != nil {
		t.Fatal(err)
	}
	if generated != 3 {
		t.Fatalf("generated = %d, want system ring + 2 tenants", generated)
	}
	for _, tenantID := range []string{"", "t_a", "t_b"} {
		data, err := km.JWKS(tenantID)
		if err != nil {
			t.Fatalf("jwks for %q: %v", tenantID, err)
		}
		if kids := jwksKids(t, data); len(kids) != 1 {
			t.Fatalf("jwks for %q has %d keys, want 1", tenantID, len(kids))
		}
	}
}

// uniqueActiveStore 用互斥锁模拟 DB 的 (tenant_id, status='active') 唯一索引，
// 供并发用例复现「多个副本同时为新租户造 key」的真实竞争。
type uniqueActiveStore struct {
	mu      sync.Mutex
	records []oidc.KeyRecord
	pem     map[string]string
}

func (s *uniqueActiveStore) snapshot() []oidc.KeyRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]oidc.KeyRecord, 0, len(s.records))
	for _, rec := range s.records {
		rec.PrivatePEM = s.pem[rec.Kid]
		out = append(out, rec)
	}
	return out
}

func (s *uniqueActiveStore) LoadAll(context.Context) ([]oidc.KeyRecord, error) {
	return s.snapshot(), nil
}

func (s *uniqueActiveStore) LoadTenant(_ context.Context, tenantID string) ([]oidc.KeyRecord, error) {
	var out []oidc.KeyRecord
	for _, rec := range s.snapshot() {
		if rec.TenantID == tenantID {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (s *uniqueActiveStore) Save(_ context.Context, rec oidc.KeyRecord, privatePEM string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.Status == "active" {
		for _, existing := range s.records {
			if existing.TenantID == rec.TenantID && existing.Status == "active" && existing.Kid != rec.Kid {
				return errors.New(`duplicate key value violates unique constraint "uq_jwks_tenant_active"`)
			}
		}
	}
	s.records = append(s.records, rec)
	if s.pem == nil {
		s.pem = map[string]string{}
	}
	s.pem[rec.Kid] = privatePEM
	return nil
}

func (s *uniqueActiveStore) RetireOthers(_ context.Context, tenantID, keepKid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.records {
		if s.records[i].TenantID == tenantID && s.records[i].Status == "active" && s.records[i].Kid != keepKid {
			s.records[i].Status = "retired"
		}
	}
	return nil
}

// TestConcurrentTenantKeyCreationConverges 是多副本并发的真实形态：多个实例同时
// 为新租户造 key，唯一索引只放行一个，其余实例必须回库收敛到同一把 key，
// 而不是各自留着未持久化的私钥继续签发。
func TestConcurrentTenantKeyCreationConverges(t *testing.T) {
	ctx := context.Background()
	issuer := "https://auth.example.com"
	gate := oidc.NewTestGate(nil, nil, nil, "")
	store := &uniqueActiveStore{}

	const instances = 4
	managers := make([]*oidc.KeyManager, instances)
	for i := range managers {
		managers[i] = oidc.NewKeyManagerWithStore(issuer, gate, store, "app")
	}
	errs := make([]error, instances)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range managers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			errs[i] = managers[i].EnsureTenantKey(ctx, "t_race")
		}(i)
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("instance %d: %v", i, err)
		}
	}

	kid0, _, err := managers[0].CurrentKey("t_race")
	if err != nil {
		t.Fatal(err)
	}
	actives := 0
	for _, rec := range store.snapshot() {
		if rec.TenantID == "t_race" && rec.Status == "active" {
			actives++
			if rec.Kid != kid0 {
				t.Fatalf("persisted active kid %s != instance 0 kid %s", rec.Kid, kid0)
			}
		}
	}
	if actives != 1 {
		t.Fatalf("persisted active keys = %d, want exactly 1", actives)
	}
	for i := 1; i < instances; i++ {
		kid, _, err := managers[i].CurrentKey("t_race")
		if err != nil || kid != kid0 {
			t.Fatalf("instance %d converged to %q / %v, want %q", i, kid, err, kid0)
		}
	}

	token, err := managers[0].Sign(oidc.TokenClaims{TenantID: "t_race", Subject: "u1", Audience: "app"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < instances; i++ {
		if _, err := managers[i].VerifyToken(ctx, token); err != nil {
			t.Fatalf("instance %d must verify the shared key: %v", i, err)
		}
	}
}

// TestVerifyUnknownKidDoesNotHammerStore 守护重载的代价边界：kid 与 tid 都来自
// 未认证 token，随机 kid 不能把每次验签都放大成一次 DB 查询。
func TestVerifyUnknownKidDoesNotHammerStore(t *testing.T) {
	ctx := context.Background()
	store := &raceKeyStore{}
	km := oidc.NewKeyManagerWithStore("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""), store, "app")

	bogus := func(kid, tenantID string) string {
		header := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"alg":"RS256","kid":%q,"typ":"at+jwt"}`, kid)))
		payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(
			`{"tid":%q,"iss":"https://auth.example.com","sub":"u1","aud":["app"],"exp":%d,"iat":%d}`,
			tenantID, time.Now().Add(time.Minute).Unix(), time.Now().Unix())))
		return header + "." + payload + ".c2ln"
	}

	for i := 0; i < 3; i++ {
		if _, err := km.VerifyToken(ctx, bogus("k_unknown", "t_ghost")); err == nil {
			t.Fatal("unknown kid must be rejected")
		}
	}
	if store.loads != 1 {
		t.Fatalf("same unknown kid reloaded %d times, want 1", store.loads)
	}

	if _, err := km.VerifyToken(ctx, bogus("k_unknown_2", "t_ghost")); err == nil {
		t.Fatal("unknown kid must be rejected")
	}
	if store.loads != 2 {
		t.Fatalf("a different kid must trigger its own reload, loads = %d", store.loads)
	}
}
