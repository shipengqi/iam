package mail_test

import (
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/mail"
)

func TestTemplateRendererBilingualSubjectsAndBodies(t *testing.T) {
	r := mail.NewTemplateRenderer()
	brand := mail.Brand{
		ProductName: "Northstar ID", OrganizationName: "Northstar",
		PrimaryColor: "#12AB34", Copyright: "© 2026 Northstar",
	}
	values := map[string]string{"link": "https://pages.example.com/reset-password?tenant_id=t1&token=abc", "minutes": "30"}

	zhSubject, zhBody, err := r.Render(mail.RenderSpec{
		Kind: mail.KindPasswordReset, Language: "zh-CN", Brand: brand, Values: values,
	})
	if err != nil {
		t.Fatal(err)
	}
	if zhSubject != "重置你的密码" || !strings.Contains(zhBody, "30 分钟") {
		t.Fatalf("chinese render: subject=%q body=%s", zhSubject, zhBody)
	}
	if !strings.Contains(zhBody, "Northstar ID") || !strings.Contains(zhBody, "#12AB34") {
		t.Fatalf("brand missing from body: %s", zhBody)
	}
	if !strings.Contains(zhBody, "token=abc") || !strings.Contains(zhBody, "tenant_id=t1") {
		t.Fatalf("link missing from body: %s", zhBody)
	}

	enSubject, enBody, err := r.Render(mail.RenderSpec{
		Kind: mail.KindPasswordReset, Language: "en_US", Brand: brand, Values: values,
	})
	if err != nil {
		t.Fatal(err)
	}
	if enSubject != "Reset your password" || !strings.Contains(enBody, "30 minute(s)") {
		t.Fatalf("english render: subject=%q body=%s", enSubject, enBody)
	}
	if strings.Contains(enBody, "重置你的密码") {
		t.Fatalf("english body leaked chinese copy: %s", enBody)
	}
}

func TestTemplateRendererVerifyExpiryAndPasswordChanged(t *testing.T) {
	r := mail.NewTemplateRenderer()
	values := map[string]string{"link": "https://pages.example.com/verify-email?tenant_id=t1&token=abc", "minutes": "1440"}
	subject, body, err := r.Render(mail.RenderSpec{
		Kind: mail.KindEmailVerify, Language: "en", Values: values,
	})
	if err != nil {
		t.Fatal(err)
	}
	if subject != "Verify your email" || !strings.Contains(body, "24 hour(s)") {
		t.Fatalf("verify render: subject=%q body=%s", subject, body)
	}
	subject, body, err = r.Render(mail.RenderSpec{Kind: mail.KindPasswordChanged, Language: "zh"})
	if err != nil {
		t.Fatal(err)
	}
	if subject != "你的密码已变更" || !strings.Contains(body, "登录会话已失效") || strings.Contains(body, "<a href") {
		t.Fatalf("changed render: subject=%q body=%s", subject, body)
	}
}

func TestTemplateRendererEscapesBrandAndRejectsBadInputs(t *testing.T) {
	r := mail.NewTemplateRenderer()
	brand := mail.Brand{ProductName: "<script>alert(1)</script>", PrimaryColor: "red"}
	_, body, err := r.Render(mail.RenderSpec{
		Kind: mail.KindPasswordReset, Language: "zh", Brand: brand,
		Values: map[string]string{"link": "https://example.com/reset?token=abc", "minutes": "15"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, "<script>") || !strings.Contains(body, "&lt;script&gt;") {
		t.Fatalf("brand not escaped: %s", body)
	}
	if !strings.Contains(body, mail.DefaultBrand().PrimaryColor) {
		t.Fatalf("invalid brand color must fall back: %s", body)
	}
	if _, _, err := r.Render(mail.RenderSpec{Kind: mail.Kind("unknown")}); err == nil {
		t.Fatal("unknown kind must fail")
	}
	fallbackSubject, _, err := r.Render(mail.RenderSpec{Kind: mail.KindPasswordReset, Language: "fr", Values: map[string]string{"minutes": "15"}})
	if err != nil || fallbackSubject != "重置你的密码" {
		t.Fatalf("unsupported language must use default: subject=%q err=%v", fallbackSubject, err)
	}
	if _, _, err := r.Render(mail.RenderSpec{Kind: mail.KindPasswordReset, Language: "zh"}); err == nil {
		t.Fatal("missing expiry must fail")
	}
}

func TestNormalizeLanguage(t *testing.T) {
	for raw, want := range map[string]string{
		"zh-CN": "zh", "zh_CN": "zh", "EN-us": "en", " fr ": "",
	} {
		if got := mail.NormalizeLanguage(raw); got != want {
			t.Fatalf("NormalizeLanguage(%q) = %q, want %q", raw, got, want)
		}
	}
}
