package brandresolve_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/appbranding"
	"github.com/iam-platform/iam/packages/go/platform/brandresolve"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

type source struct {
	overlay appbranding.Overlay
	ok      bool
	err     error
	calls   int
	client  string
}

func (s *source) PublishedByClientID(_ context.Context, _, clientID string) (appbranding.Overlay, bool, error) {
	s.calls++
	s.client = clientID
	return s.overlay, s.ok, s.err
}

type failingReader struct{ err error }

func (f failingReader) Published(context.Context, string) (tenantbranding.Config, error) {
	return tenantbranding.Config{}, f.err
}

func baseConfig() tenantbranding.Config {
	register, forgot := true, false
	return tenantbranding.Config{
		TenantID:   "t1",
		LogoURL:    "/tenant.svg",
		FaviconURL: "/tenant.ico",
		Locale:     []string{"zh-CN", "en"},
		Login: &tenantbranding.LoginFlags{
			ShowRegister: &register, ShowForgotPassword: &forgot,
			Copy: map[string]tenantbranding.LoginCopy{
				"zh-CN": {Headline: "租户标题", Desc: "租户说明"},
				"en":    {Headline: "Tenant", Desc: "Tenant desc"},
			},
		},
	}
}
func TestResolveUsesTenantBrandWithoutClientOrOverlay(t *testing.T) {
	base := baseConfig()
	for _, tc := range []struct {
		name   string
		client string
		src    *source
	}{
		{"no client", "  ", &source{}},
		{"unknown client", "unknown", &source{}},
		{"published empty overlay", "app1", &source{ok: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver, err := brandresolve.New(tenantbranding.StaticReader{Config: base}, tc.src)
			if err != nil {
				t.Fatal(err)
			}
			got, err := resolver.Resolve(context.Background(), "t1", tc.client)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, base) {
				t.Fatalf("resolved = %+v, base = %+v", got, base)
			}
			if tc.name == "no client" && tc.src.calls != 0 {
				t.Fatal("empty clientID must not query app source")
			}
		})
	}
}

func TestResolveMergesOnlyAppearanceFields(t *testing.T) {
	base := baseConfig()
	base.ProductName = "Tenant Product"
	base.OrganizationName = "Tenant Org"
	base.Copyright = "© Tenant"
	base.PrimaryColor = "#123456"
	src := &source{ok: true, overlay: appbranding.Overlay{
		ProductName:  "Acme CRM",
		LogoURL:      "https://cdn.acme.com/logo.png",
		FaviconURL:   "https://cdn.acme.com/favicon.ico",
		PrimaryColor: "#0A84FF",
		Login: &appbranding.LoginCopyOverlay{Copy: map[string]tenantbranding.LoginCopy{
			"zh-CN": {Headline: "登录 Acme CRM"},
			"fr":    {Desc: "Description Acme"},
		}},
	}}
	resolver, err := brandresolve.New(tenantbranding.StaticReader{Config: base}, src)
	if err != nil {
		t.Fatal(err)
	}
	got, err := resolver.Resolve(context.Background(), "t1", "app1")
	if err != nil {
		t.Fatal(err)
	}
	if got.TenantID != "t1" || got.OrganizationName != "Tenant Org" || got.Copyright != "© Tenant" ||
		!reflect.DeepEqual(got.Locale, []string{"zh-CN", "en"}) {
		t.Fatalf("tenant facts changed: %+v", got)
	}
	if got.ProductName != "Acme CRM" || got.LogoURL != src.overlay.LogoURL ||
		got.FaviconURL != src.overlay.FaviconURL || got.PrimaryColor != "#0A84FF" {
		t.Fatalf("overlay fields not applied: %+v", got)
	}
	if got.Login == nil || !*got.Login.ShowRegister || *got.Login.ShowForgotPassword {
		t.Fatalf("login flags changed: %+v", got.Login)
	}
	wantCopy := map[string]tenantbranding.LoginCopy{
		"zh-CN": {Headline: "登录 Acme CRM", Desc: "租户说明"},
		"en":    {Headline: "Tenant", Desc: "Tenant desc"},
		"fr":    {Desc: "Description Acme"},
	}
	if !reflect.DeepEqual(got.Login.Copy, wantCopy) {
		t.Fatalf("copy = %+v, want %+v", got.Login.Copy, wantCopy)
	}
	// base 不被合并过程修改：预览与公开端点可能共享同一份 base。
	if base.Login.Copy["zh-CN"].Headline != "租户标题" || len(base.Login.Copy) != 2 {
		t.Fatalf("base mutated: %+v", base.Login)
	}
}

func TestResolveFallsBackOnInvalidOverlayColor(t *testing.T) {
	base := baseConfig()
	base.PrimaryColor = "#123456"
	resolver, err := brandresolve.New(tenantbranding.StaticReader{Config: base},
		&source{ok: true, overlay: appbranding.Overlay{PrimaryColor: "red"}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := resolver.Resolve(context.Background(), "t1", "app1")
	if err != nil || got.PrimaryColor != "#123456" {
		t.Fatalf("invalid color must fall back: %+v, err=%v", got, err)
	}
}

func TestResolveConstructsLoginWhenBaseHasNone(t *testing.T) {
	base := tenantbranding.Default("t1")
	resolver, err := brandresolve.New(tenantbranding.StaticReader{Config: base},
		&source{ok: true, overlay: appbranding.Overlay{
			Login: &appbranding.LoginCopyOverlay{Copy: map[string]tenantbranding.LoginCopy{
				"zh-CN": {Headline: "应用标题"},
			}},
		}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := resolver.Resolve(context.Background(), "t1", "app1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Login == nil || got.Login.Copy["zh-CN"].Headline != "应用标题" ||
		got.Login.ShowRegister != nil || got.Login.ShowForgotPassword != nil {
		t.Fatalf("constructed login = %+v", got.Login)
	}
}

func TestResolvePropagatesFailures(t *testing.T) {
	want := errors.New("upstream unavailable")
	if _, err := brandresolve.New(failingReader{err: want}, nil); err == nil {
		// 依赖缺失在构造期失败，与装配约定一致。
		t.Fatal("nil source must fail construction")
	}
	resolver, err := brandresolve.New(failingReader{err: want}, &source{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Resolve(context.Background(), "t1", "app1"); !errors.Is(err, want) {
		t.Fatalf("tenant reader error lost: %v", err)
	}

	resolver, err = brandresolve.New(tenantbranding.StaticReader{Config: baseConfig()}, &source{err: want})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Resolve(context.Background(), "t1", "app1"); !errors.Is(err, want) {
		t.Fatalf("app source error lost: %v", err)
	}
	if _, err := brandresolve.New(nil, &source{}); err == nil {
		t.Fatal("nil reader must fail construction")
	}
}
