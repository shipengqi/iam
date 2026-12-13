package service_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// validationField 断言错误是管理面校验错误，并取出 details.field 便于定位到具体字段。
func validationField(t *testing.T, err error) string {
	t.Helper()
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation {
		t.Fatalf("want validation error, got %v", err)
	}
	details, ok := apiErr.Details.(map[string]string)
	if !ok {
		t.Fatalf("validation error must carry field details, got %#v", apiErr.Details)
	}
	return details["field"]
}

// IdP 的 URL 是租户可控的出网目标，写入期必须挡住非 https/ldaps、IP 字面量与内网主机。
func TestIdPCreateRejectsNonPublicIdPURLs(t *testing.T) {
	cases := []struct {
		name         string
		providerType string
		config       string
		wantField    string
	}{
		{
			"oidc plaintext scheme", "oidc",
			`{"oidc":{"issuer":"http://idp.example.com","client_id":"cid","client_secret":"s"}}`,
			"config.oidc.issuer",
		},
		{
			"oidc loopback ip", "oidc",
			`{"oidc":{"issuer":"https://127.0.0.1","client_id":"cid","client_secret":"s"}}`,
			"config.oidc.issuer",
		},
		{
			"oidc ipv6 loopback", "oidc",
			`{"oidc":{"issuer":"https://[::1]:8443","client_id":"cid","client_secret":"s"}}`,
			"config.oidc.issuer",
		},
		{
			"oidc rfc1918 address", "oidc",
			`{"oidc":{"issuer":"https://10.1.2.3/oidc","client_id":"cid","client_secret":"s"}}`,
			"config.oidc.issuer",
		},
		{
			"oidc link-local metadata address", "oidc",
			`{"oidc":{"issuer":"https://169.254.169.254/latest/meta-data","client_id":"cid","client_secret":"s"}}`,
			"config.oidc.issuer",
		},
		{
			"oidc localhost", "oidc",
			`{"oidc":{"issuer":"https://localhost:8443","client_id":"cid","client_secret":"s"}}`,
			"config.oidc.issuer",
		},
		{
			"oidc cloud metadata host", "oidc",
			`{"oidc":{"issuer":"https://metadata.google.internal","client_id":"cid","client_secret":"s"}}`,
			"config.oidc.issuer",
		},
		{
			"oidc reserved internal suffix", "oidc",
			`{"oidc":{"issuer":"https://idp.internal","client_id":"cid","client_secret":"s"}}`,
			"config.oidc.issuer",
		},
		{
			"oidc userinfo", "oidc",
			`{"oidc":{"issuer":"https://user:pass@idp.example.com","client_id":"cid","client_secret":"s"}}`,
			"config.oidc.issuer",
		},
		{
			"oidc relative url", "oidc",
			`{"oidc":{"issuer":"/realms/corp","client_id":"cid","client_secret":"s"}}`,
			"config.oidc.issuer",
		},
		{
			"github plaintext api url", "github",
			`{"github":{"client_id":"cid","client_secret":"s","api_url":"http://api.github.com"}}`,
			"config.github.api_url",
		},
		{
			"cas private address", "cas",
			`{"cas":{"base_url":"https://192.168.1.10/cas"}}`,
			"config.cas.base_url",
		},
		{
			"ldap plaintext scheme", "ldap",
			`{"ldap":{"url":"ldap://dir.example.com","base_dn":"dc=example,dc=com"}}`,
			"config.ldap.url",
		},
		{
			"wechat_mp plaintext api base", "wechat_mp",
			`{"wechat_mp":{"app_id":"wx","app_secret":"s","api_base_url":"http://api.weixin.qq.com"}}`,
			"config.wechat_mp.api_base_url",
		},
		{
			"wechat_web loopback auth url", "wechat_web",
			`{"wechat_web":{"app_id":"wx","app_secret":"s","auth_url":"https://127.0.0.1/connect/qrconnect"}}`,
			"config.wechat_web.auth_url",
		},
		{
			"alipay loopback gateway", "alipay",
			`{"alipay":{"app_id":"ali","private_key":"pk","alipay_public_key":"pub","gateway":"https://127.0.0.1:8080"}}`,
			"config.alipay.gateway",
		},
		{
			"saml plaintext base url", "saml",
			`{"saml":{"metadata_xml":"<xml/>","base_url":"http://sp.example.com"}}`,
			"config.saml.base_url",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newMemIDPRepo()
			svc := service.NewIdPService(repo)
			_, err := svc.Create(idpCtx(), service.IdPCreateInput{
				Key: "corp", Type: tc.providerType, Config: json.RawMessage(tc.config),
			})
			if got := validationField(t, err); got != tc.wantField {
				t.Fatalf("field = %q, want %q (err: %v)", got, tc.wantField, err)
			}
			if len(repo.providers) != 0 {
				t.Fatalf("rejected provider must not be persisted, got %d rows", len(repo.providers))
			}
		})
	}
}

// 合规配置必须照常通过：显式端口、默认端点省略、ldaps 目录、内联证书内容。
func TestIdPCreateAcceptsPublicIdPURLs(t *testing.T) {
	cases := []struct {
		name         string
		providerType string
		config       string
	}{
		{
			"oidc with explicit port and path", "oidc",
			`{"oidc":{"issuer":"https://idp.example.com:8443/realms/corp","client_id":"cid","client_secret":"s"}}`,
		},
		{
			"github default endpoints", "github",
			`{"github":{"client_id":"cid","client_secret":"s"}}`,
		},
		{
			"cas https base url", "cas",
			`{"cas":{"base_url":"https://sso.example.edu/cas"}}`,
		},
		{
			"ldap over ldaps", "ldap",
			`{"ldap":{"url":"ldaps://dir.example.com:636","base_dn":"dc=example,dc=com"}}`,
		},
		{
			"wechat_mp default endpoints", "wechat_mp",
			`{"wechat_mp":{"app_id":"wx","app_secret":"s"}}`,
		},
		{
			"alipay public key only", "alipay",
			`{"alipay":{"app_id":"ali","private_key":"pk","alipay_public_key":"pub"}}`,
		},
		{
			"alipay inline public cert", "alipay",
			`{"alipay":{"app_id":"ali","private_key":"pk","alipay_public_cert":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := service.NewIdPService(newMemIDPRepo())
			if _, err := svc.Create(idpCtx(), service.IdPCreateInput{
				Key: "corp", Type: tc.providerType, Config: json.RawMessage(tc.config),
			}); err != nil {
				t.Fatalf("public configuration must be accepted, got %v", err)
			}
		})
	}
}

// 证书只接受内容：任何路径字段都必须拒绝，否则租户输入会变成任意文件读取。
func TestIdPCreateRejectsAlipayCertificatePaths(t *testing.T) {
	cases := []struct{ name, config, wantField string }{
		{
			"app cert path",
			`{"alipay":{"app_id":"ali","private_key":"pk","alipay_public_key":"pub","app_cert_path":"/etc/ssl/app.crt"}}`,
			"config.alipay.app_cert_path",
		},
		{
			"alipay public cert path",
			`{"alipay":{"app_id":"ali","private_key":"pk","alipay_public_key":"pub","alipay_public_cert_path":"/etc/passwd"}}`,
			"config.alipay.alipay_public_cert_path",
		},
		{
			"alipay root cert traversal",
			`{"alipay":{"app_id":"ali","private_key":"pk","alipay_public_key":"pub","alipay_root_cert_path":"../../etc/passwd"}}`,
			"config.alipay.alipay_root_cert_path",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newMemIDPRepo()
			svc := service.NewIdPService(repo)
			_, err := svc.Create(idpCtx(), service.IdPCreateInput{
				Key: "ali", Type: "alipay", Config: json.RawMessage(tc.config),
			})
			if got := validationField(t, err); got != tc.wantField {
				t.Fatalf("field = %q, want %q (err: %v)", got, tc.wantField, err)
			}
			if len(repo.providers) != 0 {
				t.Fatalf("rejected provider must not be persisted")
			}
		})
	}
}

// 旧配置只有路径、没有证书内容时，必填校验不能靠路径通过。
func TestIdPCreateRequiresAlipayCertContentNotPath(t *testing.T) {
	svc := service.NewIdPService(newMemIDPRepo())
	_, err := svc.Create(idpCtx(), service.IdPCreateInput{
		Key: "ali", Type: "alipay",
		Config: json.RawMessage(`{"alipay":{"app_id":"ali","private_key":"pk","alipay_public_cert_path":"/etc/ssl/alipay.crt"}}`),
	})
	if got := validationField(t, err); got != "config.alipay.alipay_public_cert_path" {
		t.Fatalf("path field must be rejected before required-content check, got %q (%v)", got, err)
	}
}

// Update 走合并后的配置，同样要过 URL 校验，且失败时不能落库。
func TestIdPUpdateRejectsNonPublicURLFromMergedConfig(t *testing.T) {
	repo := newMemIDPRepo()
	svc := service.NewIdPService(repo)
	if _, err := svc.Create(idpCtx(), service.IdPCreateInput{
		Key: "corp", Type: "oidc", Config: json.RawMessage(oidcConfig),
	}); err != nil {
		t.Fatal(err)
	}

	err := svc.Update(idpCtx(), "corp", service.IdPUpdateInput{
		Config: json.RawMessage(`{"oidc":{"issuer":"https://169.254.169.254"}}`),
	})
	if got := validationField(t, err); got != "config.oidc.issuer" {
		t.Fatalf("merged config must be re-validated, got field %q (%v)", got, err)
	}
	stored, _ := repo.Get(idpCtx(), "corp")
	if !strings.Contains(stored.Config, "https://idp.example.com") {
		t.Fatalf("rejected update must not be persisted: %s", stored.Config)
	}
}
