package tenantadmission

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// TestAdmitRegionMatrix 是原 region_gate_test.go 六个地域组合的迁移版：
// 从「直接打私有 gate」改为「打 deep module 的唯一外部 seam」。
func TestAdmitRegionMatrix(t *testing.T) {
	cases := []struct {
		name       string
		own        string
		tenant     string
		wantForbid bool
	}{
		{"matching region passes", "cn-north-1", "cn-north-1", false},
		{"case-insensitive match", "CN-NORTH-1", "cn-north-1", false},
		{"cross region forbidden", "cn-south-1", "cn-north-1", true},
		{"own region unset passes", "", "cn-north-1", false},
		{"tenant region unset passes", "cn-south-1", "", false},
		{"both unset passes", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			source := NewMemoryTenantSource()
			source.Set("t_1", DefaultSnapshot(tc.tenant, 1))
			svc := NewService(source, tc.own, time.Minute)
			adm, err := svc.Admit(context.Background(), "t_1")
			if tc.wantForbid {
				if !IsRegionDenied(err) {
					t.Fatalf("expected region denial, got %v", err)
				}
				if adm != nil {
					t.Fatal("denied admission must be nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("expected pass, got %v", err)
			}
			if adm == nil || adm.Region() != tc.tenant {
				t.Fatalf("unexpected admission: %+v", adm)
			}
		})
	}
}

// TestAdmitDenialIsPreciseAPIError 守护 response.Fail 的类型断言约束：
// 拒绝必须是精确 *response.APIError，HTTP 状态码与错误码必须正确。
func TestAdmitDenialIsPreciseAPIError(t *testing.T) {
	source := NewMemoryTenantSource()
	source.Set("t_1", DefaultSnapshot("cn-north-1", 1))
	svc := NewService(source, "cn-south-1", time.Minute)

	_, err := svc.Admit(context.Background(), "t_1")
	apiErr, ok := err.(*response.APIError)
	if !ok {
		t.Fatalf("expected precise *response.APIError, got %T", err)
	}
	if apiErr.Code != response.CodeForbidden || apiErr.HTTPStatus != http.StatusForbidden {
		t.Fatalf("region denial = %+v", apiErr)
	}
	if !IsRegionDenied(err) || IsUnavailable(err) {
		t.Fatal("region denial misclassified")
	}
	if got := HTTPStatusFor(err); got != http.StatusForbidden {
		t.Fatalf("HTTPStatusFor = %d", got)
	}
	if got := GRPCCodeFor(err); got != CodeTenantRegionMismatch {
		t.Fatalf("GRPCCodeFor = %q", got)
	}
}

// TestTTLForcesReload 证明 TTL 兜底真实存在：
// 版本对账失败时缓存仍可用，但超过 TTL 后必须重载；重载失败即 503。
func TestTTLForcesReload(t *testing.T) {
	source := NewMemoryTenantSource()
	source.Set("t_1", DefaultSnapshot("", 1))
	svc := NewService(source, "", time.Minute)
	fakeNow := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return fakeNow }

	if _, err := svc.Admit(context.Background(), "t_1"); err != nil {
		t.Fatalf("first admit: %v", err)
	}
	versionErr := errors.New("version lookup failed")
	loadErr := errors.New("db failed")
	source.SetVersionErr(versionErr)
	source.SetLoadErr(loadErr)

	// 缓存新鲜：版本对账失败 + 完整读取失败，仍可用缓存（带地域 gate）。
	if _, err := svc.Admit(context.Background(), "t_1"); err != nil {
		t.Fatalf("fresh cache should serve: %v", err)
	}
	loadsBefore, versionsBefore := source.CallCounts()
	if versionsBefore == 0 || loadsBefore < 2 {
		t.Fatalf("expected version reconciliation and full reload, got loads=%d versions=%d", loadsBefore, versionsBefore)
	}

	// 超过 TTL：缓存不再新鲜，DB 故障必须 fail-closed。
	fakeNow = fakeNow.Add(2 * time.Minute)
	_, err := svc.Admit(context.Background(), "t_1")
	if !IsUnavailable(err) {
		t.Fatalf("expired cache + db failure must be unavailable, got %v", err)
	}
	loadsAfter, _ := source.CallCounts()
	if loadsAfter <= loadsBefore {
		t.Fatalf("TTL expiry did not force reload: loads %d -> %d", loadsBefore, loadsAfter)
	}
	if got := HTTPStatusFor(err); got != http.StatusServiceUnavailable {
		t.Fatalf("HTTPStatusFor = %d", got)
	}
}

// TestVersionReconciliationForcesReload 证明 version 对账能发现策略变更。
func TestVersionReconciliationForcesReload(t *testing.T) {
	source := NewMemoryTenantSource()
	source.Set("t_1", DefaultSnapshot("", 1))
	svc := NewService(source, "", time.Hour)
	ctx := context.Background()

	adm, err := svc.Admit(ctx, "t_1")
	if err != nil || adm.PolicyVersion() != 1 {
		t.Fatalf("first admit: %+v %v", adm, err)
	}
	// 模拟 admin 改地域并递增版本。
	snap := DefaultSnapshot("", 2)
	snap.Config.Auth.CustomClaims = map[string]string{"tier": "gold"}
	source.Set("t_1", snap)

	adm, err = svc.Admit(ctx, "t_1")
	if err != nil {
		t.Fatalf("second admit: %v", err)
	}
	if adm.PolicyVersion() != 2 || adm.CustomClaims()["tier"] != "gold" {
		t.Fatalf("stale cache served: %+v", adm)
	}
	loads, versions := source.CallCounts()
	if loads != 2 || versions != 1 {
		t.Fatalf("expected 2 loads and 1 version check, got %d/%d", loads, versions)
	}
}

// TestInvalidateDropsCache 证明变更失效 seam 有效：
// 数据源持续故障时旧缓存仍可放行；Invalidate 删除 key 后，无缓存可用必须 503。
func TestInvalidateDropsCache(t *testing.T) {
	source := NewMemoryTenantSource()
	source.Set("t_1", DefaultSnapshot("cn-north-1", 1))
	svc := NewService(source, "cn-north-1", time.Hour)
	ctx := context.Background()
	if _, err := svc.Admit(ctx, "t_1"); err != nil {
		t.Fatalf("first admit: %v", err)
	}

	// 数据源持续故障：LoadVersion 与 Load 都返回错误，且此后不再恢复。
	// 缓存仍新鲜时允许读缓存，这是 Invalidate 之前必须保持的行为。
	source.SetVersionErr(errors.New("reconciliation unavailable"))
	source.SetLoadErr(errors.New("db down"))
	if _, err := svc.Admit(ctx, "t_1"); err != nil {
		t.Fatalf("fresh cache should still serve: %v", err)
	}

	// Invalidate 删除 key 后：缓存不可用 + 数据源仍故障 -> STATE_UNAVAILABLE。
	// 若 delete(s.cache, tenantID) 缺失，这里会读到旧缓存并返回成功，用例即失败。
	svc.Invalidate("t_1")
	_, err := svc.Admit(ctx, "t_1")
	if !IsUnavailable(err) {
		t.Fatalf("after invalidate must be STATE_UNAVAILABLE, got %v", err)
	}
	if got := HTTPStatusFor(err); got != http.StatusServiceUnavailable {
		t.Fatalf("HTTPStatusFor = %d", got)
	}
}

// TestDBFailureWithoutFreshCacheIsUnavailable 是 fail-closed 核心断言：
// DB 故障且无新鲜缓存时返回 503，绝不回退默认配置放行。
func TestDBFailureWithoutFreshCacheIsUnavailable(t *testing.T) {
	source := NewMemoryTenantSource()
	source.SetLoadErr(errors.New("db down"))
	svc := NewService(source, "", time.Minute)

	adm, err := svc.Admit(context.Background(), "t_1")
	if adm != nil || !IsUnavailable(err) {
		t.Fatalf("expected 503 denial, got %+v %v", adm, err)
	}
	apiErr := err.(*response.APIError)
	if apiErr.Code != CodeStateUnavailable || apiErr.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("unexpected denial: %+v", apiErr)
	}
	if got := GRPCCodeFor(err); got != CodeStateUnavailable {
		t.Fatalf("GRPCCodeFor = %q", got)
	}
}

// TestGRPCCodeForUnknownIsUnavailable 证明未知错误也不放行。
func TestGRPCCodeForUnknownIsUnavailable(t *testing.T) {
	if got := GRPCCodeFor(errors.New("unknown")); got != CodeStateUnavailable {
		t.Fatalf("GRPCCodeFor = %q", got)
	}
	if got := HTTPStatusFor(errors.New("unknown")); got != http.StatusServiceUnavailable {
		t.Fatalf("HTTPStatusFor = %d", got)
	}
}

// TestEmptyTenantIDRejected 收紧 fail-open：无租户上下文返回 400，不查库、不地域放行。
func TestEmptyTenantIDRejected(t *testing.T) {
	for _, tid := range []string{"", "   "} {
		source := NewMemoryTenantSource()
		svc := NewService(source, "cn-south-1", time.Minute)
		adm, err := svc.Admit(context.Background(), tid)
		if !IsTenantRequired(err) {
			t.Fatalf("tenant %q should be rejected as tenant-required, got %v", tid, err)
		}
		if adm != nil {
			t.Fatalf("tenant %q must not yield admission: %+v", tid, adm)
		}
		apiErr, ok := err.(*response.APIError)
		if !ok || apiErr.HTTPStatus != http.StatusBadRequest {
			t.Fatalf("tenant %q denial must be 400, got %+v", tid, err)
		}
		loads, versions := source.CallCounts()
		if loads != 0 || versions != 0 {
			t.Fatalf("empty tenant should not touch source: %d/%d", loads, versions)
		}
	}
}

// TestNotFoundTenantIsRejected 关闭 fail-open：租户不存在不再退回默认配置。
func TestNotFoundTenantIsRejected(t *testing.T) {
	svc := NewService(NewMemoryTenantSource(), "cn-south-1", time.Minute)
	adm, err := svc.Admit(context.Background(), "t_missing")
	if adm != nil || !IsTenantNotFound(err) {
		t.Fatalf("missing tenant must be rejected: %+v %v", adm, err)
	}
	apiErr, ok := err.(*response.APIError)
	if !ok || apiErr.Code != CodeTenantNotFound || apiErr.HTTPStatus != http.StatusNotFound {
		t.Fatalf("unexpected not-found denial: %+v", err)
	}
	if got := GRPCCodeFor(err); got != CodeTenantNotFound {
		t.Fatalf("GRPCCodeFor = %q, want %q", got, CodeTenantNotFound)
	}
	loads, versions := svc.source.(*MemoryTenantSource).CallCounts()
	if loads == 0 {
		t.Fatalf("not-found decision must read source: loads=%d versions=%d", loads, versions)
	}
}

// TestTenantLifecycleDenials 覆盖存在但不可准入的租户：suspended/disabled/deleted
// 各自返回稳定机器码；active 仍然放行。成功返回后不得读取旧配置。
func TestTenantLifecycleDenials(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		status     string
		wantCode   string
		wantStatus int
	}{
		{"suspended", "suspended", CodeTenantDisabled, http.StatusForbidden},
		{"disabled", "disabled", CodeTenantDisabled, http.StatusForbidden},
		{"pending", "pending", CodeTenantDisabled, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := NewMemoryTenantSource()
			snap := DefaultSnapshot("", 1)
			snap.Status = tc.status
			source.Set("t_1", snap)
			svc := NewService(source, "", time.Minute)

			adm, err := svc.Admit(ctx, "t_1")
			if adm != nil || !IsTenantDisabled(err) {
				t.Fatalf("status %q must be denied: %+v %v", tc.status, adm, err)
			}
			apiErr, ok := err.(*response.APIError)
			if !ok || apiErr.Code != tc.wantCode || apiErr.HTTPStatus != tc.wantStatus {
				t.Fatalf("status %q denial = %+v", tc.status, err)
			}
			if got := GRPCCodeFor(err); got != tc.wantCode {
				t.Fatalf("GRPCCodeFor = %q, want %q", got, tc.wantCode)
			}
		})
	}

	t.Run("active passes", func(t *testing.T) {
		source := NewMemoryTenantSource()
		source.Set("t_1", DefaultSnapshot("cn-north-1", 1))
		svc := NewService(source, "cn-north-1", time.Minute)
		adm, err := svc.Admit(ctx, "t_1")
		if err != nil || adm == nil || adm.Region() != "cn-north-1" {
			t.Fatalf("active tenant must pass: %+v %v", adm, err)
		}
	})
}

// TestDeletedTenantDenialIsAuthoritative 证明软删除在版本对账阶段即可发现，
// 不等待 TTL 过期，也不会继续使用此前缓存的 active 快照。
func TestDeletedTenantDenialIsAuthoritative(t *testing.T) {
	source := NewMemoryTenantSource()
	source.Set("t_1", DefaultSnapshot("", 1))
	svc := NewService(source, "", time.Hour)
	if _, err := svc.Admit(context.Background(), "t_1"); err != nil {
		t.Fatalf("first admit: %v", err)
	}

	source.SetVersionErr(ErrTenantDeleted)
	source.SetLoadErr(ErrTenantDeleted)
	adm, err := svc.Admit(context.Background(), "t_1")
	if adm != nil || !IsTenantDeleted(err) {
		t.Fatalf("deleted tenant must be denied without waiting for TTL: %+v %v", adm, err)
	}
	apiErr, ok := err.(*response.APIError)
	if !ok || apiErr.Code != CodeTenantDeleted || apiErr.HTTPStatus != http.StatusNotFound {
		t.Fatalf("unexpected deleted denial: %+v", err)
	}
	if got := GRPCCodeFor(err); got != CodeTenantDeleted {
		t.Fatalf("GRPCCodeFor = %q, want %q", got, CodeTenantDeleted)
	}
}

// TestStubAdmission 证明外部 seam 有第二个 adapter，且可编程/可计数。
func TestStubAdmission(t *testing.T) {
	stub := NewStubAdmission()
	want := NewAdmission(domain.DefaultTenantConfig(), "cn-north-1", 7)
	stub.SetAdmitted(want)
	adm, err := stub.Admit(context.Background(), "t_1")
	if err != nil || adm != want || stub.CallCount() != 1 || stub.LastTenantID != "t_1" {
		t.Fatalf("stub success path: %+v %v calls=%d", adm, err, stub.CallCount())
	}
	stub.SetErr(RegionDenial())
	if _, err := stub.Admit(context.Background(), "t_2"); !IsRegionDenied(err) || stub.CallCount() != 2 {
		t.Fatalf("stub denial path: %v calls=%d", err, stub.CallCount())
	}
	stub.Invalidate("t_1") // 无副作用，但必须满足接口
}

// TestCacheTTLFromEnv 验证 TTL 环境配置（非法值回退默认值）。
func TestCacheTTLFromEnv(t *testing.T) {
	t.Setenv(cacheTTLEnv, "5")
	if got := CacheTTLFromEnv(); got != 5*time.Second {
		t.Fatalf("CacheTTLFromEnv = %v", got)
	}
	t.Setenv(cacheTTLEnv, "invalid")
	if got := CacheTTLFromEnv(); got != DefaultCacheTTL {
		t.Fatalf("invalid env should fall back to %v, got %v", DefaultCacheTTL, got)
	}
	t.Setenv(cacheTTLEnv, "")
	if got := NewService(NewMemoryTenantSource(), "", 0).ttl; got != DefaultCacheTTL {
		t.Fatalf("NewService fallback ttl = %v", got)
	}
}

// TestNewServiceRejectsNilSource 是装配期守卫的守护用例：
// 旧实现把 nil source 退到 MemoryTenantSource，进而在 ErrNotFound 后返回默认配置——静默放行。
// 现在装配错误必须在启动期就炸掉。
func TestNewServiceRejectsNilSource(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("nil config source must panic at wiring time")
		}
	}()
	_ = NewService(nil, "", time.Minute)
}

// TestMustAdmissionRejectsNil 同上：nil 准入依赖在构造期失败，不留运行期降级空间。
func TestMustAdmissionRejectsNil(t *testing.T) {
	stub := NewStubAdmission()
	if got := MustAdmission(stub); got != TenantAdmission(stub) {
		t.Fatalf("non-nil admission must pass through, got %v", got)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("nil admission must panic at wiring time")
		}
	}()
	_ = MustAdmission(nil)
}

// TestAdmitNormalizesZeroPolicyVersion 证明 0 -> 1 的归一化只发生在 module 出口：
// 缓存内保留数据源原始值（version 对账仍同域比较），对外暴露的 pv 恒 >= 1。
func TestAdmitNormalizesZeroPolicyVersion(t *testing.T) {
	source := NewMemoryTenantSource()
	source.Set("t_1", DefaultSnapshot("", 0))
	svc := NewService(source, "", time.Minute)

	adm, err := svc.Admit(context.Background(), "t_1")
	if err != nil {
		t.Fatalf("admit: %v", err)
	}
	if adm.PolicyVersion() != DefaultPolicyVersion {
		t.Fatalf("policy version = %d, want %d", adm.PolicyVersion(), DefaultPolicyVersion)
	}

	svc.mu.RLock()
	raw := svc.cache["t_1"].snap.PolicyVersion
	svc.mu.RUnlock()
	if raw != 0 {
		t.Fatalf("cache must keep the raw version for reconciliation, got %d", raw)
	}

	// 第二次走缓存命中的对账路径，归一化结果必须一致。
	adm, err = svc.Admit(context.Background(), "t_1")
	if err != nil || adm.PolicyVersion() != DefaultPolicyVersion {
		t.Fatalf("cached admit = %+v %v", adm, err)
	}
}

// 配置读取兼容适配层（Legacy 系列符号）已在本轮全部删除；
// C1 核心地域判定/TTL/version/缓存降级/503 用例保持不变。
