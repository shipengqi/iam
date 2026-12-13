// Package dpop implements RFC 9449 sender-constrained access tokens.
//
// 边界：本模块只回答「证明 JWT 是否由嵌入公钥签名，且与本次 HTTP 请求绑定」，
// 并把公钥的 RFC 7638 缩略图 jkt 交给 token 签发侧写入 cnf。
// jti 重放由调用方注入的 ReplayChecker 原子判定；缺失时构造失败（fail-closed）。
package dpop

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

var (
	ErrInvalidProof = errors.New("dpop: invalid proof")
	ErrReplay       = errors.New("dpop: proof replayed")
)

type Proof struct {
	JKT   string
	HTTP  string // htm
	URI   string // htu
	Nonce string
	JTI   string
	IAT   time.Time
	ATH   string
}

// ReplayChecker 原子判断 jti 是否首次出现（带 TTL）。
type ReplayChecker interface {
	Accept(ctx context.Context, jkt, jti string, iat time.Time) (bool, error)
}

type Verifier struct {
	replay ReplayChecker
	now    func() time.Time
	skew   time.Duration
}

func NewVerifier(replay ReplayChecker) (*Verifier, error) {
	if replay == nil {
		return nil, errors.New("dpop: replay checker is required")
	}
	return &Verifier{replay: replay, now: time.Now, skew: time.Minute}, nil
}

// Verify 校验 DPoP 证明。method/URI 必须与 htm/htu 一致；
// accessToken 非空时证明必须携带匹配的 ath（RFC 9449 §4.2）。
func (v *Verifier) Verify(ctx context.Context, raw, method, uri, accessToken string) (Proof, error) {
	if v == nil || strings.TrimSpace(raw) == "" {
		return Proof{}, ErrInvalidProof
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Proof{}, ErrInvalidProof
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Proof{}, ErrInvalidProof
	}
	var header struct {
		Alg string         `json:"alg"`
		Typ string         `json:"typ"`
		JWK map[string]any `json:"jwk"`
	}
	if err := json.Unmarshal(hb, &header); err != nil {
		return Proof{}, ErrInvalidProof
	}
	if !strings.EqualFold(header.Typ, "dpop+jwt") || len(header.JWK) == 0 {
		return Proof{}, ErrInvalidProof
	}
	// RFC 9449 §4.3：jwk 头必须是公钥。带任何私钥成员（d/p/q/dp/dq/qi）的证明
	// 一律拒绝，避免客户端把私钥材料写进可被日志与代理记录的头部。
	if hasPrivateMembers(header.JWK) {
		return Proof{}, ErrInvalidProof
	}
	key, err := jwk.ParseKey(mustJSON(header.JWK))
	if err != nil {
		return Proof{}, ErrInvalidProof
	}
	var alg jwa.SignatureAlgorithm
	switch header.Alg {
	case "ES256":
		alg = jwa.ES256()
	case "RS256":
		alg = jwa.RS256()
	default:
		return Proof{}, ErrInvalidProof
	}
	if _, err := jwt.Parse([]byte(raw), jwt.WithKey(alg, key), jwt.WithValidate(false)); err != nil {
		return Proof{}, ErrInvalidProof
	}
	tok, err := jwt.Parse([]byte(raw), jwt.WithVerify(false), jwt.WithValidate(false))
	if err != nil {
		return Proof{}, ErrInvalidProof
	}
	var p Proof
	if err := tok.Get("htm", &p.HTTP); err != nil || !strings.EqualFold(p.HTTP, method) {
		return Proof{}, ErrInvalidProof
	}
	if err := tok.Get("htu", &p.URI); err != nil {
		return Proof{}, ErrInvalidProof
	}
	gotURI, err := normalizeURI(p.URI)
	if err != nil {
		return Proof{}, ErrInvalidProof
	}
	wantURI, err := normalizeURI(uri)
	if err != nil || gotURI != wantURI {
		return Proof{}, ErrInvalidProof
	}
	if err := tok.Get("jti", &p.JTI); err != nil || p.JTI == "" {
		return Proof{}, ErrInvalidProof
	}
	iat, ok := tok.IssuedAt()
	if !ok {
		return Proof{}, ErrInvalidProof
	}
	p.IAT = iat.UTC()
	now := v.now()
	if p.IAT.After(now.Add(v.skew)) || p.IAT.Before(now.Add(-v.skew)) {
		return Proof{}, ErrInvalidProof
	}
	_ = tok.Get("nonce", &p.Nonce)
	p.JKT, err = Thumbprint(key)
	if err != nil {
		return Proof{}, ErrInvalidProof
	}
	if accessToken != "" {
		if err := tok.Get("ath", &p.ATH); err != nil || p.ATH != ATH(accessToken) {
			return Proof{}, ErrInvalidProof
		}
	}
	accepted, err := v.replay.Accept(ctx, p.JKT, p.JTI, p.IAT)
	if err != nil {
		return Proof{}, err
	}
	if !accepted {
		return Proof{}, ErrReplay
	}
	return p, nil
}

// ATH 是 RFC 9449 §4.2 的 access token hash（SHA-256 的 base64url）。
func ATH(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func normalizeURI(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", ErrInvalidProof
	}
	u.RawQuery, u.Fragment = "", ""
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + u.EscapedPath(), nil
}

func mustJSON(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return data
}

// privateJWKMembers 是 JWK 中仅属于私钥的成员名（RFC 7517 §4、RFC 7518 §6）。
var privateJWKMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// hasPrivateMembers 判断 jwk 头是否携带私钥或对称密钥材料。
func hasPrivateMembers(raw map[string]any) bool {
	for _, name := range privateJWKMembers {
		if _, ok := raw[name]; ok {
			return true
		}
	}
	return false
}

// Thumbprint 计算 RFC 7638 JWK thumbprint（EC/RSA 必需成员，按字典序序列化）。
//
// 只接受公钥：私钥（或其对称密钥）没有 RFC 7638 缩略图，传进来即报错，
// 保证「签进 cnf 的 jkt」一定来自可公开的密钥材料。
func Thumbprint(key jwk.Key) (string, error) {
	var raw crypto.PublicKey
	if err := jwk.Export(key, &raw); err != nil {
		return "", err
	}
	var canonical []byte
	var err error
	switch p := raw.(type) {
	case *ecdsa.PublicKey:
		canonical, err = ecCanonical(p)
	case *rsa.PublicKey:
		canonical, err = rsaCanonical(p)
	default:
		return "", errors.New("dpop: unsupported key type")
	}
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func bigEndian(e int) []byte {
	if e == 0 {
		return []byte{0}
	}
	out := make([]byte, 0, 4)
	for e > 0 {
		out = append([]byte{byte(e & 0xff)}, out...)
		e >>= 8
	}
	return out
}

// ecCanonical 按 RFC 7638 序列化 P-256 公钥。
//
// 坐标必须定长：big.Int.Bytes() 会丢掉前导零字节，约 1/256 的 X 或 Y 因此变成
// 31 字节，算出的 jkt 与按 RFC 7518 定长编码的客户端不一致（客户端按 32 字节
// 编码并签名）。这里用 FillBytes 强制 32 字节，保证双方缩略图同源。
func ecCanonical(p *ecdsa.PublicKey) ([]byte, error) {
	if p.Curve != elliptic.P256() {
		return nil, errors.New("dpop: unsupported EC curve")
	}
	x := p.X.FillBytes(make([]byte, 32))
	y := p.Y.FillBytes(make([]byte, 32))
	return json.Marshal(struct {
		Crv string `json:"crv"`
		Kty string `json:"kty"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}{"P-256", "EC", base64.RawURLEncoding.EncodeToString(x), base64.RawURLEncoding.EncodeToString(y)})
}

func rsaCanonical(p *rsa.PublicKey) ([]byte, error) {
	return json.Marshal(struct {
		E   string `json:"e"`
		Kty string `json:"kty"`
		N   string `json:"n"`
	}{base64.RawURLEncoding.EncodeToString(bigEndian(p.E)), "RSA", base64.RawURLEncoding.EncodeToString(p.N.Bytes())})
}
