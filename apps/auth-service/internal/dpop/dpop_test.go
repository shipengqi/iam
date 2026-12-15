package dpop

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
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

// pair 同时持有签名用的私钥与写进 jwk 头的公钥。
// 真实客户端只把公钥放进头部；把私钥塞进 jwk 头是 RFC 9449 §4.3 明确禁止的，
// 因此测试必须分开持有两把钥匙，不能拿一把私钥兼任。
type pair struct {
	sign jwk.Key
	pub  jwk.Key
}

func ecPair(t *testing.T) pair {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sign, err := jwk.Import(priv)
	if err != nil {
		t.Fatalf("import private key: %v", err)
	}
	pub, err := jwk.Import(&priv.PublicKey)
	if err != nil {
		t.Fatalf("import public key: %v", err)
	}
	_ = pub.Set("kid", "test")
	return pair{sign: sign, pub: pub}
}

func signProofWith(t *testing.T, signKey, headerKey jwk.Key, alg jwa.SignatureAlgorithm, claims map[string]any, typ string) string {
	t.Helper()
	tok := jwt.New()
	for k, v := range claims {
		if err := tok.Set(k, v); err != nil {
			t.Fatalf("set %s: %v", k, err)
		}
	}
	hdrs := jws.NewHeaders()
	_ = hdrs.Set("typ", typ)
	_ = hdrs.Set("jwk", headerKey)
	raw, err := jwt.Sign(tok, jwt.WithKey(alg, signKey, jws.WithProtectedHeaders(hdrs)))
	if err != nil {
		t.Fatalf("sign proof: %v", err)
	}
	return string(raw)
}

func signProof(t *testing.T, key pair, alg jwa.SignatureAlgorithm, claims map[string]any, typ string) string {
	t.Helper()
	return signProofWith(t, key.sign, key.pub, alg, claims, typ)
}

// oracleThumbprint 用 jwx 自身的 RFC 7638 实现作为独立参照，
// 避免「用被测实现验证被测实现」。
func oracleThumbprint(t *testing.T, key jwk.Key) string {
	t.Helper()
	sum, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatalf("jwx thumbprint: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(sum)
}

func baseClaims(method, uri, jti string) map[string]any {
	return map[string]any{
		"htm": method, "htu": uri, "jti": jti,
		"iat": time.Now().Unix(),
	}
}

func TestVerifyAcceptsValidProofAndBindsJKT(t *testing.T) {
	key := ecPair(t)
	v, err := NewVerifier(&memoryReplay{seen: map[string]bool{}})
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
	if want := oracleThumbprint(t, key.pub); got.JKT != want {
		t.Fatalf("jkt = %q, want %q", got.JKT, want)
	}

	// 同一 jti 重放必须被拒。
	if _, err := v.Verify(context.Background(), proof, "POST", "https://api.example.com/oauth2/token", access); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay err = %v, want ErrReplay", err)
	}
}

func TestVerifyRejectsMismatches(t *testing.T) {
	key := ecPair(t)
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

// TestVerifyRejectsPrivateJWKHeader RFC 9449 §4.3：jwk 头只能是公钥。
// 私钥成员一旦被接受，客户端就会把私钥材料写进经过代理与日志的请求头。
func TestVerifyRejectsPrivateJWKHeader(t *testing.T) {
	v, _ := NewVerifier(&memoryReplay{seen: map[string]bool{}})
	claims := baseClaims("POST", "https://api.example.com/oauth2/token", "jti-3")

	t.Run("ec-d", func(t *testing.T) {
		key := ecPair(t)
		// 签名仍由私钥完成，只是把私钥本身当作 jwk 头，头部因此带 d。
		proof := signProofWith(t, key.sign, key.sign, jwa.ES256(), claims, "dpop+jwt")
		if _, err := v.Verify(context.Background(), proof, "POST", "https://api.example.com/oauth2/token", ""); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("private EC jwk header err = %v, want ErrInvalidProof", err)
		}
	})

	t.Run("rsa-p", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("rsa: %v", err)
		}
		headerKey, err := jwk.Import(rsaKey)
		if err != nil {
			t.Fatalf("import rsa: %v", err)
		}
		proof := signProofWith(t, headerKey, headerKey, jwa.RS256(), claims, "dpop+jwt")
		if _, err := v.Verify(context.Background(), proof, "POST", "https://api.example.com/oauth2/token", ""); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("private RSA jwk header err = %v, want ErrInvalidProof", err)
		}
	})
}

// TestThumbprintPadsECCoordinates P-256 坐标必须定长 32 字节。
// X=1、Y=2 是最极端的情况：按 big.Int.Bytes() 会退化成 1 字节，
// 算出的 jkt 与客户端（RFC 7518 定长编码）不一致，绑定就此失效。
func TestThumbprintPadsECCoordinates(t *testing.T) {
	key, err := jwk.Import(&ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(2)})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	got, err := Thumbprint(key)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	// 独立算出的期望值：
	// canonical = {"crv":"P-256","kty":"EC","x":"AAAA…AAE","y":"AAAA…AAI"}（各 32 字节）
	// jkt = base64url(sha256(canonical))
	const want = "KQ-r0YQMCm0yVnGippcsZK4zO7oGIjOkNRbvILjjBAo"
	if got != want {
		t.Fatalf("jkt = %q, want padded-coordinate %q", got, want)
	}
	if want != oracleThumbprint(t, key) {
		t.Fatalf("expected constant disagrees with RFC 7638 oracle")
	}
}

// TestThumbprintMatchesSpecForRandomKeys 随机密钥与 jwx 的 RFC 7638 实现逐一对齐。
func TestThumbprintMatchesSpecForRandomKeys(t *testing.T) {
	for i := 0; i < 64; i++ {
		key := ecPair(t)
		got, err := Thumbprint(key.pub)
		if err != nil {
			t.Fatalf("thumbprint: %v", err)
		}
		if want := oracleThumbprint(t, key.pub); got != want {
			t.Fatalf("iteration %d: jkt = %q, want %q", i, got, want)
		}
	}
}

func TestThumbprintRejectsPrivateKey(t *testing.T) {
	key := ecPair(t)
	if _, err := Thumbprint(key.sign); err == nil {
		t.Fatal("private key has no RFC 7638 thumbprint and must be rejected")
	}
}

func TestATHIsBase64URLSHA256(t *testing.T) {
	sum := sha256.Sum256([]byte("token"))
	if want := base64.RawURLEncoding.EncodeToString(sum[:]); ATH("token") != want {
		t.Fatalf("ath = %q, want %q", ATH("token"), want)
	}
}

func TestNewVerifierRequiresReplayChecker(t *testing.T) {
	if _, err := NewVerifier(nil); err == nil {
		t.Fatal("missing replay checker must fail closed")
	}
}

// TestVerifyStillChecksSignatureAfterSingleParse：合并两次 jwt.Parse 之后，
// 签名仍必须校验；换 payload 或换签名 key 都不能通过。
func TestVerifyStillChecksSignatureAfterSingleParse(t *testing.T) {
	const uri = "https://api.example.com/oauth2/token"
	v, _ := NewVerifier(&memoryReplay{seen: map[string]bool{}})

	t.Run("tampered payload", func(t *testing.T) {
		key := ecPair(t)
		proof := signProof(t, key, jwa.ES256(), baseClaims("POST", uri, "jti-payload"), "dpop+jwt")
		parts := strings.Split(proof, ".")
		if len(parts) != 3 {
			t.Fatalf("proof parts = %d", len(parts))
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		var claims map[string]any
		if err := json.Unmarshal(payload, &claims); err != nil {
			t.Fatal(err)
		}
		claims["jti"] = "jti-tampered"
		mutated, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		parts[1] = base64.RawURLEncoding.EncodeToString(mutated)
		if _, err := v.Verify(context.Background(), strings.Join(parts, "."), "POST", uri, ""); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("tampered payload err = %v, want ErrInvalidProof", err)
		}
	})

	t.Run("signature from another key", func(t *testing.T) {
		headerKey := ecPair(t)
		signer := ecPair(t)
		proof := signProofWith(t, signer.sign, headerKey.pub, jwa.ES256(),
			baseClaims("POST", uri, "jti-signer"), "dpop+jwt")
		if _, err := v.Verify(context.Background(), proof, "POST", uri, ""); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("foreign signature err = %v, want ErrInvalidProof", err)
		}
	})
}
