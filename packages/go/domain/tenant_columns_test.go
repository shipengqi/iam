package domain_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
)

// 身份/系统列不参与 Update，也不承载策略。新增实体列若不属于这里，
// 就必须在 domain.TenantColumns 中显式声明，否则下面的漂移测试失败。
var tenantIdentityColumns = map[string]bool{
	"id": true, "code": true, "kind": true,
	"policy_version": true, "created_at": true, "deleted_at": true,
	// gorm:"-"，不是 tenants 表的列。
	"branding": true,
}

func tenantEntityColumns() map[string]bool {
	typ := reflect.TypeFor[domain.Tenant]()
	out := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		if field.Tag.Get("gorm") == "-" {
			continue
		}
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if name != "" && name != "-" {
			out[name] = true
		}
	}
	return out
}

// TestTenantColumnsCoverAllMutableEntityFields 是「列集合 == 实体上所有非身份列」
// 的漂移测试：给 tenants 加列却忘了归类，在这里立刻失败，
// 不会等到 auth 侧拿着旧策略跑完整个 TTL 才发现。
func TestTenantColumnsCoverAllMutableEntityFields(t *testing.T) {
	entity := tenantEntityColumns()
	declared := map[string]bool{}
	for _, column := range domain.TenantColumns() {
		if declared[column.Name] {
			t.Fatalf("duplicate tenant column declaration: %s", column.Name)
		}
		declared[column.Name] = true
		if !entity[column.Name] {
			t.Errorf("declared column %q is not a field of domain.Tenant", column.Name)
		}
		if tenantIdentityColumns[column.Name] {
			t.Errorf("identity/system column %q must not be declared mutable", column.Name)
		}
	}
	for name := range entity {
		if tenantIdentityColumns[name] || declared[name] {
			continue
		}
		t.Errorf("tenant field %q has no column declaration: add it to domain.TenantColumns", name)
	}

	writable := domain.Tenant{}.MutableColumns()
	if len(writable) != len(declared) {
		t.Fatalf("writable columns = %v, declared = %v", writable, declared)
	}
	for name := range declared {
		if _, ok := writable[name]; !ok {
			t.Errorf("declared column %q missing from MutableColumns", name)
		}
	}
	for _, banned := range []string{"id", "code", "kind", "policy_version", "created_at", "deleted_at"} {
		if _, ok := writable[banned]; ok {
			t.Errorf("identity/system column %q leaked into write set", banned)
		}
	}
}

// 每列各自的改动都要被版本判据看到；非策略列与身份列不得误判。
func TestTenantPolicyColumnsDriveVersionDecision(t *testing.T) {
	base := domain.Tenant{
		ID: "t1", Code: "acme", Kind: domain.TenantBusiness, Name: "Acme",
		Status: "active", Region: "cn-north-1", StorageMode: "shared",
		AuthPolicy: "auth", PasswordPolicy: "password", LoginPolicy: "login",
		PolicyVersion: 1,
	}
	mutators := map[string]func(*domain.Tenant){
		"name":            func(t *domain.Tenant) { t.Name = "Renamed" },
		"status":          func(t *domain.Tenant) { t.Status = "suspended" },
		"domain":          func(t *domain.Tenant) { t.Domain = "acme.example" },
		"region":          func(t *domain.Tenant) { t.Region = "cn-east-1" },
		"storage_mode":    func(t *domain.Tenant) { t.StorageMode = "dedicated" },
		"auth_policy":     func(t *domain.Tenant) { t.AuthPolicy = "auth-v2" },
		"password_policy": func(t *domain.Tenant) { t.PasswordPolicy = "password-v2" },
		"login_policy":    func(t *domain.Tenant) { t.LoginPolicy = "login-v2" },
		"updated_at":      func(t *domain.Tenant) { t.UpdatedAt = t.UpdatedAt.Add(1) },
	}

	var policyColumns int
	for _, column := range domain.TenantColumns() {
		mutate, ok := mutators[column.Name]
		if !ok {
			t.Fatalf("column %q has no test mutation: extend the contract test", column.Name)
		}
		next := base
		mutate(&next)
		if got := domain.TenantPolicyChanged(base, next); got != column.Policy {
			t.Errorf("column %q: PolicyChanged=%v, want %v", column.Name, got, column.Policy)
		}
		if column.Policy {
			policyColumns++
		}
	}
	if policyColumns != 5 {
		t.Fatalf("policy columns = %d, want status/region/auth/password/login", policyColumns)
	}

	// 身份列即使被改动也不触发版本递增。
	identity := base
	identity.ID = "t2"
	identity.Code = "other"
	identity.Kind = domain.TenantPlatform
	identity.PolicyVersion = 99
	if domain.TenantPolicyChanged(base, identity) {
		t.Fatal("identity/version columns must not advance policy_version")
	}
	if domain.TenantPolicyChanged(base, base) {
		t.Fatal("unchanged tenant must not advance policy_version")
	}
}
