package federation

import (
	"strings"
	"testing"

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
