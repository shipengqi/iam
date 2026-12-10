package configwire_test

import (
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/configwire"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestDecodeAppBrandingDraftRejectsNonWhitelistFields(t *testing.T) {
	for _, raw := range []string{
		`{"organizationName":"Acme"}`,
		`{"copyright":"© 2026"}`,
		`{"locale":["zh-CN"]}`,
		`{"tenantId":"t1"}`,
		`{"login":{"showRegister":true}}`,
		`{"login":{"showForgotPassword":true}}`,
	} {
		_, _, err := configwire.DecodeAppBrandingDraft([]byte(raw))
		apiErr, ok := err.(*response.APIError)
		if !ok || apiErr.Code != response.CodeValidation {
			t.Fatalf("%s: error = %v", raw, err)
		}
		details, ok := apiErr.Details.(map[string]string)
		if !ok || !strings.Contains(details["reason"], "不能覆盖") {
			t.Fatalf("%s: details = %v", raw, apiErr.Details)
		}
	}
}

func TestDecodeAppBrandingDraftAcceptsWhitelist(t *testing.T) {
	overlay, normalized, err := configwire.DecodeAppBrandingDraft([]byte(
		`{"productName":"Acme CRM","primaryColor":"#0A84FF","login":{"copy":{"zh-CN":{"headline":"登录"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if overlay.ProductName != "Acme CRM" || overlay.PrimaryColor != "#0A84FF" ||
		overlay.Login.Copy["zh-CN"].Headline != "登录" {
		t.Fatalf("overlay = %+v", overlay)
	}
	if !strings.Contains(normalized, `"productName":"Acme CRM"`) {
		t.Fatalf("normalized = %s", normalized)
	}
	if _, _, err := configwire.DecodeAppBrandingDraft([]byte(`{"primaryColor":"red"}`)); err == nil {
		t.Fatal("invalid color must be rejected")
	}
}

func TestDecodeAppBrandingDraftRejectsUnsafeAssetURLs(t *testing.T) {
	for _, raw := range []string{
		`{"logoUrl":"http://cdn.acme.com/logo.png"}`,
		`{"logoUrl":"https://127.0.0.1/logo.png"}`,
		`{"logoUrl":"https://localhost/logo.png"}`,
		`{"logoUrl":"https://user@cdn.acme.com/logo.png"}`,
		`{"logoUrl":"https://cdn.acme.com:8443/logo.png"}`,
		`{"logoUrl":"data:image/png;base64,AAAA"}`,
		`{"faviconUrl":"//cdn.acme.com/favicon.ico"}`,
	} {
		if _, _, err := configwire.DecodeAppBrandingDraft([]byte(raw)); err == nil {
			t.Errorf("%s must be rejected", raw)
		}
	}
	for _, raw := range []string{
		`{"logoUrl":"https://cdn.acme.com/logo.png"}`,
		`{"faviconUrl":"/favicon.ico"}`,
	} {
		if _, _, err := configwire.DecodeAppBrandingDraft([]byte(raw)); err != nil {
			t.Errorf("%s must be accepted: %v", raw, err)
		}
	}
}
