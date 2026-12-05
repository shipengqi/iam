package tenantbranding_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

// TestDefaultDerivesFromMailDefault 是漂移测试：四个品牌字面量只能有一份，
// 管理端、公开端点与邮件都从这条声明派生。
func TestDefaultDerivesFromMailDefault(t *testing.T) {
	got := tenantbranding.Default("t1")
	want := mail.DefaultBrand()
	if got.ProductName != want.ProductName || got.OrganizationName != want.OrganizationName ||
		got.Copyright != want.Copyright || got.PrimaryColor != want.PrimaryColor {
		t.Fatalf("default = %+v, mail default = %+v", got, want)
	}
	if got.TenantID != "t1" {
		t.Fatalf("tenant = %q", got.TenantID)
	}
}

// TestConfigWireShapeSingleDeclaration 固定 wire 键集合：任一消费者再私自加字段
// 都会在漂移测试里暴露。
func TestConfigWireShapeSingleDeclaration(t *testing.T) {
	cfg := tenantbranding.Default("t1")
	cfg.LogoURL = "/logo.svg"
	cfg.FaviconURL = "/favicon.ico"
	cfg.Locale = []string{"zh-CN"}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"tenantId", "productName", "organizationName", "copyright",
		"primaryColor", "logoUrl", "faviconUrl", "locale"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("wire key %q missing from shared Config", key)
		}
	}
	if _, ok := fields["login"]; ok {
		t.Error("login must be omitted when unset")
	}
	if _, ok := fields["draftVersion"]; ok {
		t.Error("published wire must not carry draft metadata")
	}
}

func TestNormalizeFallsBackAndRejectsUnknownFields(t *testing.T) {
	got, _, err := tenantbranding.Normalize("t1", `{"productName":"Acme","primaryColor":"red"}`)
	if err != nil {
		t.Fatal(err)
	}
	if got.ProductName != "Acme" || got.PrimaryColor != mail.DefaultBrand().PrimaryColor {
		t.Fatalf("normalized = %+v", got)
	}
	if got.TenantID != "t1" {
		t.Fatalf("tenant claim overridden incorrectly: %q", got.TenantID)
	}
	if _, _, err := tenantbranding.Normalize("t1", `{"surprise":1}`); err == nil {
		t.Fatal("unknown field must be rejected")
	}
	if _, _, err := tenantbranding.Normalize("t1", `{"login":{"showBanner":true}}`); err == nil {
		t.Fatal("unknown login flag must be rejected")
	}
}

func TestNormalizeKeepsExplicitFalseAndNormalizedJSON(t *testing.T) {
	cfg, normalized, err := tenantbranding.Normalize("t1", `{"login":{"showRegister":false}}`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Login == nil || cfg.Login.ShowRegister == nil || *cfg.Login.ShowRegister {
		t.Fatalf("explicit false lost: %+v", cfg.Login)
	}
	if !strings.Contains(normalized, `"showRegister":false`) {
		t.Fatalf("normalized = %s", normalized)
	}
	if strings.Contains(normalized, "draftVersion") {
		t.Fatalf("normalized config leaked metadata: %s", normalized)
	}
}

func TestValidPrimaryColorUsesMailRule(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{{"#AABBCC", true}, {"#aabbcc", true}, {"red", false}, {"#FFF", false}, {"#12345678", false}} {
		if got := tenantbranding.ValidPrimaryColor(tc.value); got != tc.want {
			t.Errorf("ValidPrimaryColor(%q) = %v, want %v", tc.value, got, tc.want)
		}
	}
}
