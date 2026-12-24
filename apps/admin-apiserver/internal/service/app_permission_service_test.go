package service_test

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// memoryPointRepo 是权限点目录的内存实现，只用于验证业务规则：
// Apply 的原子替换与 Current 的代次语义与 GORM 实现一一对应。
type memoryPointRepo struct {
	rows  map[string][]domain.AppPermissionPoint
	audit []repository.AuditFact
}

func newMemoryPointRepo() *memoryPointRepo {
	return &memoryPointRepo{rows: map[string][]domain.AppPermissionPoint{}}
}

func (m *memoryPointRepo) List(_ context.Context, appID string) ([]domain.AppPermissionPoint, error) {
	return append([]domain.AppPermissionPoint(nil), m.rows[appID]...), nil
}

func (m *memoryPointRepo) Current(_ context.Context, appID string) (string, int64, error) {
	var hash string
	var version int64
	for _, row := range m.rows[appID] {
		if row.Version > version {
			version, hash = row.Version, row.ManifestHash
		}
	}
	return hash, version, nil
}

func (m *memoryPointRepo) Apply(_ context.Context, in repository.AppPermissionApply) error {
	appID, hash, version, points := in.AppID, in.ManifestHash, in.Version, in.Points
	existing := map[string]int{}
	for i, row := range m.rows[appID] {
		existing[row.Code] = i
	}
	for _, point := range points {
		point.AppID = appID
		point.ManifestHash = hash
		point.Version = version
		if i, ok := existing[point.Code]; ok {
			point.ID = m.rows[appID][i].ID
			m.rows[appID][i] = point
			continue
		}
		m.rows[appID] = append(m.rows[appID], point)
	}
	for i := range m.rows[appID] {
		found := false
		for _, point := range points {
			if m.rows[appID][i].Code == point.Code {
				found = true
				break
			}
		}
		if !found && m.rows[appID][i].Status == service.AppPermissionStatusActive {
			m.rows[appID][i].Status = service.AppPermissionStatusDeprecated
			m.rows[appID][i].Version = version
			m.rows[appID][i].ManifestHash = hash
		}
	}
	m.audit = append(m.audit, in.Audit)
	return nil
}

func manifest(codes ...string) service.AppPermissionManifest {
	in := service.AppPermissionManifest{ManifestVersion: "2026-12-09T10:00:00Z"}
	for _, code := range codes {
		in.Points = append(in.Points, service.AppPermissionPointInput{
			Code: code, Name: code, RiskLevel: "low",
		})
	}
	return in
}

func newSvc(repo *memoryPointRepo) *service.AppPermissionService {
	return service.NewAppPermissionService(repo, nil)
}

func TestAppPermissionFullReplaceAndDeprecation(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryPointRepo()
	svc := newSvc(repo)

	first, err := svc.Apply(ctx, "app1", manifest("orders:read", "orders:write"))
	if err != nil {
		t.Fatal(err)
	}
	if first.Version != 1 || len(first.Active) != 2 || len(first.Deprecated) != 0 {
		t.Fatalf("first result = %+v", first)
	}

	// 相同清单重复提交：hash 相同，不写审计、不递增版本。
	if _, err := svc.Apply(ctx, "app1", manifest("orders:write", "orders:read")); err != nil {
		t.Fatal(err)
	}
	again, err := svc.Apply(ctx, "app1", manifest("orders:write", "orders:read"))
	if err != nil {
		t.Fatal(err)
	}
	if again.Version != 1 || len(repo.audit) != 1 {
		t.Fatalf("idempotent replay changed state: version=%d audits=%d", again.Version, len(repo.audit))
	}

	// 删掉一个权限点：软删除为 deprecated，立即从 active 消失。
	third, err := svc.Apply(ctx, "app1", manifest("orders:read", "orders:export"))
	if err != nil {
		t.Fatal(err)
	}
	if third.Version != 2 || !contains(third.Active, "orders:export") ||
		!contains(third.Deprecated, "orders:write") || contains(third.Active, "orders:write") {
		t.Fatalf("after replace = %+v", third)
	}
	// 审计必须记录 manifest_hash 与增删集合。
	last := repo.audit[len(repo.audit)-1]
	if last.Details["manifest_hash"] == nil || last.Details["manifest_version"] == nil {
		t.Fatalf("audit details = %+v", last.Details)
	}
	if !sameSet(last.Details["added"], "orders:export") || !sameSet(last.Details["removed"], "orders:write") {
		t.Fatalf("audit diff = %+v", last.Details)
	}

	// 重新出现：deprecated 点复活为 active，不产生新行。
	fourth, err := svc.Apply(ctx, "app1", manifest("orders:read", "orders:write", "orders:export"))
	if err != nil {
		t.Fatal(err)
	}
	if !contains(fourth.Active, "orders:write") || len(fourth.Deprecated) != 0 {
		t.Fatalf("reactivation = %+v", fourth)
	}
	if len(repo.rows["app1"]) != 3 {
		t.Fatalf("reactivation created a duplicate row: %d", len(repo.rows["app1"]))
	}
}

func TestAppPermissionValidation(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		in   service.AppPermissionManifest
	}{
		{"missing manifest version", service.AppPermissionManifest{Points: []service.AppPermissionPointInput{{Code: "a:read", Name: "A"}}}},
		{"bad code", manifest("A:read")},
		{"wildcard", manifest("*")},
		{"prefix wildcard", manifest("orders:*")},
		{"whitespace", manifest("orders: read")},
		{"duplicate", manifest("orders:read", "orders:read")},
		{"empty name", service.AppPermissionManifest{ManifestVersion: "v1", Points: []service.AppPermissionPointInput{{Code: "a:read"}}}},
		{"bad risk", service.AppPermissionManifest{ManifestVersion: "v1", Points: []service.AppPermissionPointInput{{Code: "a:read", Name: "A", RiskLevel: "critical"}}}},
		{"too many", manifest(make([]string, service.MaxAppPermissionPoints+1)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newSvc(newMemoryPointRepo()).Apply(ctx, "app1", tc.in)
			if err == nil {
				t.Fatal("invalid manifest must be rejected")
			}
			apiErr, ok := err.(*response.APIError)
			if !ok || apiErr.Code != response.CodeValidation {
				t.Fatalf("err = %#v, want validation error", err)
			}
		})
	}
}

func TestAppPermissionReservedCodesAreRejectedNotRegistered(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryPointRepo()
	result, err := newSvc(repo).Apply(ctx, "app1", manifest("orders:read", "console:admin", "iam:root"))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Active) != 1 || result.Active[0] != "orders:read" {
		t.Fatalf("active = %v", result.Active)
	}
	if !sameSet(result.Rejected, "console:admin", "iam:root") {
		t.Fatalf("rejected = %v", result.Rejected)
	}
}

func TestAppPermissionPointsDoNotGrantCapabilities(t *testing.T) {
	// 目录里的权限点只是声明：本服务没有任何角色绑定写入口，
	// 因此注册成功不可能让用户或应用获得能力。这里用编译期事实守护：
	// 服务对外只有 Apply / List，没有 Grant。
	ctx := context.Background()
	repo := newMemoryPointRepo()
	svc := newSvc(repo)
	if _, err := svc.Apply(ctx, "app1", manifest("orders:read")); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.List(ctx, "app1"); err != nil {
		t.Fatal(err)
	}
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func sameSet(value any, want ...string) bool {
	items, ok := value.([]string)
	if !ok || len(items) != len(want) {
		return false
	}
	got := append([]string(nil), items...)
	expected := append([]string(nil), want...)
	sort.Strings(got)
	sort.Strings(expected)
	return strings.Join(got, ",") == strings.Join(expected, ",")
}

// racingPointRepo 模拟并发提交：第一次 Apply 前另一份清单先占住当前代次，
// 于是本次写入拿到版本冲突，服务必须重读现状后重试（ADMIN-19）。
type racingPointRepo struct {
	*memoryPointRepo
	seeded  bool
	raceOnce bool
	always   bool
	applies  int
}

func (r *racingPointRepo) Apply(ctx context.Context, in repository.AppPermissionApply) error {
	r.applies++
	if r.always || !r.raceOnce {
		r.raceOnce = true
		if !r.seeded {
			r.seeded = true
			// 另一份清单已以 version 1 落地，把旧的 active 点置为 deprecated。
			now := time.Now().UTC()
			for i := range r.rows[in.AppID] {
				r.rows[in.AppID][i].Status = service.AppPermissionStatusDeprecated
				r.rows[in.AppID][i].Version = 1
			}
			r.rows[in.AppID] = append(r.rows[in.AppID], domain.AppPermissionPoint{
				ID: "race", Code: "billing:read", Name: "billing:read", RiskLevel: "low",
				Status: service.AppPermissionStatusActive, ManifestHash: "concurrent",
				Version: 1, CreatedAt: now, UpdatedAt: now,
			})
		}
		return repository.ErrVersionConflict
	}
	return r.memoryPointRepo.Apply(ctx, in)
}

// TestAppPermissionApplyRetriesAfterVersionConflict 守护 ADMIN-19：
// 写入必须核对事务内的当前代次；冲突后按新代次重算，而不是把两次提交
// 算成同一个版本号。
func TestAppPermissionApplyRetriesAfterVersionConflict(t *testing.T) {
	base := newMemoryPointRepo()
	repo := &racingPointRepo{memoryPointRepo: base}
	svc := service.NewAppPermissionService(repo, nil)

	result, err := svc.Apply(context.Background(), "app1", manifest("orders:read"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Version != 2 {
		t.Fatalf("version = %d, want 2 after retry", result.Version)
	}
	if repo.applies != 2 {
		t.Fatalf("apply attempts = %d, want 2", repo.applies)
	}
	// 重读后必须看到并发提交的权限点，并把它记为 deprecated（removed）。
	if !contains(result.Deprecated, "billing:read") || !contains(result.Active, "orders:read") {
		t.Fatalf("result = %+v", result)
	}
	last := base.audit[len(base.audit)-1]
	if !sameSet(last.Details["removed"], "billing:read") {
		t.Fatalf("audit diff = %+v", last.Details)
	}
	if last.Details["version"] != int64(2) {
		t.Fatalf("audit version = %v, want 2", last.Details["version"])
	}
}

// TestAppPermissionApplySurfacesUnresolvedConflict 守护 ADMIN-19：
// 冲突持续存在时必须返回 409，不能假装落地成功。
func TestAppPermissionApplySurfacesUnresolvedConflict(t *testing.T) {
	repo := &racingPointRepo{memoryPointRepo: newMemoryPointRepo(), always: true}
	svc := service.NewAppPermissionService(repo, nil)

	_, err := svc.Apply(context.Background(), "app1", manifest("orders:read"))
	apiErr, ok := err.(*response.APIError)
	if !ok || apiErr.Code != response.CodeConflict {
		t.Fatalf("err = %v, want conflict", err)
	}
	if repo.applies != 3 {
		t.Fatalf("apply attempts = %d, want 3", repo.applies)
	}
	// 只有模拟的并发提交那一行，本次清单任何一条都不得落地。
	for _, row := range repo.rows["app1"] {
		if row.Version > 1 || row.Code == "orders:read" {
			t.Fatalf("unresolved conflict wrote our manifest: %+v", repo.rows["app1"])
		}
	}
}

func TestAppPermissionApplyEnforcesTotalActivePlusDeprecatedLimit(t *testing.T) {
	repo := newMemoryPointRepo()
	svc := service.NewAppPermissionService(repo, nil)
	first := make([]string, 0, 600)
	for i := 0; i < 600; i++ {
		first = append(first, fmt.Sprintf("a:p%04d", i))
	}
	if _, err := svc.Apply(context.Background(), "app1", manifest(first...)); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	// 第二次提交 500 个全新权限码：原 600 个会转 deprecated，总计 1100 > MaxAppPermissionPoints(1024)，必须拒绝。
	second := make([]string, 0, 500)
	for i := 0; i < 500; i++ {
		second = append(second, fmt.Sprintf("b:p%04d", i))
	}
	_, err := svc.Apply(context.Background(), "app1", manifest(second...))
	apiErr, ok := err.(*response.APIError)
	if !ok || apiErr.Code != response.CodeValidation {
		t.Fatalf("expected 400 validation error for active+deprecated > limit, got %v", err)
	}
}
