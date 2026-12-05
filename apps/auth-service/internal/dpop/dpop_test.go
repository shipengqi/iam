package dpop

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

type memoryReplay struct {
	seen map[string]bool
	err  error
}

func (m *memoryReplay) Accept(_ context.Context, jkt, jti string, _ time.Time) (bool, error) {
	if m.err != nil {
		return false, m.err
	}
	key := jkt + "|" + jti
	if m.seen[key] {
		return false, nil
	}
	m.seen[key] = true
	return true, nil
}

func signProof(t *testing.T, key jwk.Key, alg jwa.SignatureAlgorithm, claims map[string]any, typ string) string {
	t.Helper()
	tok := jwt.New()
	for k, v := range claims {
		if err := tok.Set(k, v); err != nil {
			t.Fatalf("set %s: %v", k, err)
		}
	}
	hdrs := jws.NewHeaders()
	_ = hdrs.Set("typ", typ)
	_ = hdrs.Set("jwk", key)
	raw, err := jwt.Sign(tok, jwt.WithKey(alg, key, jws.WithProtectedHeaders(hdrs)))
	if err != nil {
		t.Fatalf("sign proof: %v", err)
	}
	return string(raw)
}

func ecKey(t *testing.T) jwk.Key {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	key, err := jwk.Import(priv)
	if err != nil {
		t.Fatalf("import key: %v", err)
	}
	_ = key.Set("kid", "test")
	return key
}

func baseClaims(method, uri, jti string) map[string]any {
	return map[string]any{
		"htm": method, "htu": uri, "jti": jti,
		"iat": time.Now().Unix(),
	}
}

func TestVerifyAcceptsValidProofAndBindsJKT(t *testing.T) {
	key := ecKey(t)
	replay := &memoryReplay{seen: map[string]bool{}}
	v, err := NewVerifier(replay)
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	access := "machine.access.token"
	claims := baseClaims("POST", "https://api.example.com/oauth2/token?x=1", "jti-1")
	claims["ath"] = ATH(access)
	proof := signProof(t, key, jwa.ES256(), claims, "dpop+jwt")

	got, err := v.Verify(context.Background(), proof, "POST", "https://api.example.com/oauth2/token", access)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	expectedJKT, err := Thumbprint(key)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	if got.JKT != expectedJKT {
		t.Fatalf("jkt = %q, want %q", got.JKT, expectedJKT)
	}

	// 同一 jti 重放必须被拒。
	if _, err := v.Verify(context.Background(), proof, "POST", "https://api.example.com/oauth2/token", access); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay err = %v, want ErrReplay", err)
	}
}

func TestVerifyRejectsMismatches(t *testing.T) {
	key := ecKey(t)
	v, _ := NewVerifier(&memoryReplay{seen: map[string]bool{}})
	access := "token"
	good := baseClaims("POST", "https://api.example.com/oauth2/token", "jti-2")
	good["ath"] = ATH(access)

	cases := []struct {
		name   string
		claims map[string]any
		typ    string
		method string
		uri    string
		ath    string
	}{
		{"wrong method", good, "dpop+jwt", "GET", "https://api.example.com/oauth2/token", access},
		{"wrong uri", good, "dpop+jwt", "POST", "https://api.example.com/other", access},
		{"wrong typ", good, "JWT", "POST", "https://api.example.com/oauth2/token", access},
		{"wrong ath", good, "dpop+jwt", "POST", "https://api.example.com/oauth2/token", "different"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proof := signProof(t, key, jwa.ES256(), tc.claims, tc.typ)
			if _, err := v.Verify(context.Background(), proof, tc.method, tc.uri, tc.ath); err == nil {
				t.Fatal("mismatched proof must be rejected")
			}
		})
	}
}

func TestNewVerifierRequiresReplayChecker(t *testing.T) {
	if _, err := NewVerifier(nil); err == nil {
		t.Fatal("missing replay checker must fail closed")
	}
}
