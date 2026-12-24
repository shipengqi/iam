package federation

import (
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
)

func TestNamespaceUsesStableSourceIdentity(t *testing.T) {
	cfg := domain.IdPConfig{OIDC: &domain.OIDCIdPConfig{Issuer: "https://idp.example.com/"}}
	ns, err := Namespace("oidc", cfg)
	if err != nil || ns != "oidc:https://idp.example.com" {
		t.Fatalf("oidc namespace = %q, %v", ns, err)
	}
	// 更换发行者是新的命名空间，旧 subject 不得继承绑定。
	cfg.OIDC.Issuer = "https://idp2.example.com"
	other, err := Namespace("oidc", cfg)
	if err != nil || other == ns {
		t.Fatalf("issuer rotation must change namespace: %q %q %v", ns, other, err)
	}
	ldap := domain.IdPConfig{LDAP: &domain.LDAPIdPConfig{URL: "ldaps://dir.example.com", BaseDN: "dc=example,dc=com"}}
	if got, err := Namespace("ldap", ldap); err != nil || got != "ldap:ldaps://dir.example.com|dc=example,dc=com" {
		t.Fatalf("ldap namespace = %q, %v", got, err)
	}
	if _, err := Namespace("oidc", domain.IdPConfig{}); err == nil {
		t.Fatal("missing issuer must fail closed")
	}
	// 安全材料不得进入命名空间。
	secretCfg := domain.IdPConfig{OIDC: &domain.OIDCIdPConfig{Issuer: "https://idp.example.com", ClientSecret: "topsecret"}}
	if got, _ := Namespace("oidc", secretCfg); strings.Contains(got, "topsecret") {
		t.Fatal("namespace leaked client secret")
	}
}

func TestVerifiedClaimsRequireExplicitAssertion(t *testing.T) {
	ident := &domain.FederatedIdentity{Claims: map[string]string{
		"email_verified": "true", "phone_number_verified": "false",
	}}
	email, phone := VerifiedClaims(ident)
	if !email || phone {
		t.Fatalf("verified = %v %v", email, phone)
	}
	email, phone = VerifiedClaims(&domain.FederatedIdentity{Email: "a@example.com"})
	if email || phone {
		t.Fatal("missing claim must not be treated as verified")
	}
}

func TestMetadataRoundTripAndFingerprint(t *testing.T) {
	src := Source{Namespace: "oidc:https://idp.example.com", ProviderKey: "corp", Subject: "s-1", VerifiedEmail: true}
	ev := Evidence{
		CredentialVersion: 3, Method: MethodSelfService, ActorID: "u-1",
		StateFingerprint: Fingerprint("state"), NonceFingerprint: Fingerprint("nonce"),
	}
	raw, err := encodeMetadata(src, &domain.FederatedIdentity{Claims: map[string]string{"sub": "s-1"}}, ev)
	if err != nil {
		t.Fatal(err)
	}
	md, err := DecodeMetadata(raw)
	if err != nil {
		t.Fatal(err)
	}
	if md.SourceNamespace != src.Namespace || md.BindingMethod != MethodSelfService ||
		md.CredentialVersion != 3 || md.ActorID != "u-1" || md.StateFingerprint != Fingerprint("state") ||
		!md.VerifiedEmail || md.Claims["sub"] != "s-1" || md.ConfirmedAt.IsZero() {
		t.Fatalf("metadata mismatch: %+v", md)
	}
	if _, err := DecodeMetadata("{not-json"); err == nil {
		t.Fatal("invalid metadata must be rejected")
	}
}

func TestRecentAuthWindow(t *testing.T) {
	if MaxAuthAge <= 0 {
		t.Fatal("max auth age must be positive")
	}
	if len(Fingerprint("")) != 0 || len(Fingerprint("x")) != 64 {
		t.Fatal("fingerprint must be sha256 of non-empty input")
	}
}

func TestSAMLNamespaceUsesMetadataEntityIDAndRejectsDrift(t *testing.T) {
	xmlMeta := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp-a.example.com/saml"></EntityDescriptor>`
	// 省略 entity_id 时应从 metadata_xml 解析命名空间，不再报 ErrSourceInvalid。
	ns, err := Namespace("saml", domain.IdPConfig{SAML: &domain.SAMLIdPConfig{MetadataXML: xmlMeta}})
	if err != nil || ns != "saml:https://idp-a.example.com/saml" {
		t.Fatalf("saml namespace from metadata = %q / %v", ns, err)
	}
	// entity_id 与 metadata.EntityID 一致时放行。
	ns, err = Namespace("saml", domain.IdPConfig{SAML: &domain.SAMLIdPConfig{
		EntityID: "https://idp-a.example.com/saml", MetadataXML: xmlMeta,
	}})
	if err != nil || ns != "saml:https://idp-a.example.com/saml" {
		t.Fatalf("matching saml namespace = %q / %v", ns, err)
	}
	// 替换 metadata_xml 但保留旧 entity_id 时必须拒绝（防止冒用旧命名空间）。
	if _, err := Namespace("saml", domain.IdPConfig{SAML: &domain.SAMLIdPConfig{
		EntityID: "https://idp-old.example.com/saml", MetadataXML: xmlMeta,
	}}); err != ErrSourceInvalid {
		t.Fatalf("drifted saml entity_id err = %v, want ErrSourceInvalid", err)
	}
}

func TestNewJITUserTruncatesLongUsernameToColumnWidth(t *testing.T) {
	longEmail := strings.Repeat("a", 64) + "@example.com"
	u := newJITUser("t1", Source{Subject: "sub1"}, &domain.FederatedIdentity{Email: longEmail}, make([]byte, 32), time.Now().UTC())
	if len(u.Username) > 64 {
		t.Fatalf("jit username len = %d (> 64): %q", len(u.Username), u.Username)
	}
}
