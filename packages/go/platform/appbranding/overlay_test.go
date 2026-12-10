package appbranding_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/appbranding"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

func TestNormalizeOverlayDropsEmptyFields(t *testing.T) {
	overlay, normalized, err := appbranding.NormalizeOverlay(`{"productName":"  Acme CRM  ","logoUrl":"","login":{"copy":{"zh-CN":{"headline":" 欢迎 ","desc":"  "}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if overlay.ProductName != "Acme CRM" || overlay.LogoURL != "" {
		t.Fatalf("overlay = %+v", overlay)
	}
	if overlay.Login == nil || len(overlay.Login.Copy) != 1 {
		t.Fatalf("copy = %+v", overlay.Login)
	}
	if got := overlay.Login.Copy["zh-CN"]; got.Headline != "欢迎" || got.Desc != "" {
		t.Fatalf("copy value = %+v", got)
	}
	if strings.Contains(normalized, `"logoUrl"`) || strings.Contains(normalized, `"desc"`) {
		t.Fatalf("normalized = %s", normalized)
	}
}

func TestNormalizeOverlayRejectsUnknownFields(t *testing.T) {
	for _, raw := range []string{
		`{"organizationName":"Acme"}`,
		`{"tenantId":"t1"}`,
		`{"copyright":"© 2026"}`,
		`{"locale":["zh-CN"]}`,
		`{"login":{"showRegister":true}}`,
		`{"login":{"showForgotPassword":false}}`,
		`{"login":{"copy":{"zh-CN":{"banner":"x"}}}}`,
		`{"productName":"x","surprise":1}`,
		`[]`,
		`{"productName":"x"} {"productName":"y"}`,
	} {
		if _, _, err := appbranding.NormalizeOverlay(raw); err == nil {
			t.Errorf("overlay %s must be rejected", raw)
		}
	}
}

func TestNormalizeOverlayValidatesColorAndCopy(t *testing.T) {
	if _, _, err := appbranding.NormalizeOverlay(`{"primaryColor":"red"}`); err == nil {
		t.Fatal("invalid primaryColor must fail on write")
	}
	if _, _, err := appbranding.NormalizeOverlay(`{"primaryColor":"#AABBCC"}`); err != nil {
		t.Fatal(err)
	}
	longHeadline := strings.Repeat("x", tenantbranding.MaxHeadlineRune+1)
	if _, _, err := appbranding.NormalizeOverlay(`{"login":{"copy":{"zh-CN":{"headline":"` + longHeadline + `"}}}}`); err == nil {
		t.Fatal("overlong headline must fail")
	}
	if _, _, err := appbranding.NormalizeOverlay(`{"login":{"copy":{"not-a-locale":{"headline":"x"}}}}`); err == nil {
		t.Fatal("invalid locale tag must fail")
	}
}

func TestNormalizeOverlayEmptyIsCanonical(t *testing.T) {
	for _, raw := range []string{"", "  ", "{}", `{"productName":"  ","login":{"copy":{}}}`} {
		overlay, normalized, err := appbranding.NormalizeOverlay(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(overlay, appbranding.Overlay{}) || normalized != "{}" {
			t.Fatalf("raw %q = %+v / %s", raw, overlay, normalized)
		}
	}
}
