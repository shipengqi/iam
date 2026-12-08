package tenantbranding_test

import (
	"encoding/json"
	"reflect"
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

// TestNormalizeKeepsLocaleOrder 固定语言列表的归一化契约：首项是主语言，
// 顺序不能变；空白、空项与重复项必须在入库前被整理掉。
func TestNormalizeKeepsLocaleOrder(t *testing.T) {
	got, _, err := tenantbranding.Normalize("t1", `{"locale":[" en-US ","zh-CN","en-US","  "]}`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"en-US", "zh-CN"}
	if !reflect.DeepEqual(got.Locale, want) {
		t.Fatalf("locale = %v, want %v", got.Locale, want)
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

// TestNormalizeCopyDropsEmptyEntries 固定「未配置」的单一表示：空语言键、空字段
// 与空表都从 wire 上消失，展示层只需处理一种缺失形态。
func TestNormalizeCopyDropsEmptyEntries(t *testing.T) {
	cfg, normalized, err := tenantbranding.Normalize("t1",
		`{"login":{"copy":{" zh-CN ":{"headline":" 欢迎回到\n你的工作空间 ","desc":"  "},"en-US":{"headline":"","desc":""},"":{"headline":"orphan"}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Login == nil || len(cfg.Login.Copy) != 1 {
		t.Fatalf("copy = %+v", cfg.Login)
	}
	got, ok := cfg.Login.Copy["zh-CN"]
	if !ok {
		t.Fatalf("locale key must be trimmed: %+v", cfg.Login.Copy)
	}
	if got.Headline != "欢迎回到\n你的工作空间" || got.Desc != "" {
		t.Fatalf("copy value = %+v", got)
	}
	if !strings.Contains(normalized, `"headline":"欢迎回到\n你的工作空间"`) {
		t.Fatalf("normalized = %s", normalized)
	}
}

func TestNormalizeOmitsLoginWhenOnlyEmptyCopy(t *testing.T) {
	cfg, normalized, err := tenantbranding.Normalize("t1", `{"login":{"copy":{"zh-CN":{"headline":"  "}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Login != nil {
		t.Fatalf("empty copy must not survive normalization: %+v", cfg.Login)
	}
	if strings.Contains(normalized, `"login"`) {
		t.Fatalf("normalized = %s", normalized)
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
