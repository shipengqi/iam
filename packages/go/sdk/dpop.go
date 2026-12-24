package sdk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// DPoPSigner 生成 RFC 9449 ES256 DPoP 证明（dpop+jwt），用于客户端绑定与出示 DPoP token。
type DPoPSigner struct {
	key *ecdsa.PrivateKey
	jwk map[string]string
	jkt string
}

// NewDPoPSigner 使用给定 ES256 私钥构造 DPoP 签名器；key 为 nil 时自动生成 P-256 密钥对。
func NewDPoPSigner(key *ecdsa.PrivateKey) (*DPoPSigner, error) {
	if key == nil {
		generated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("sdk: generate dpop key: %w", err)
		}
		key = generated
	}
	if key.Curve != elliptic.P256() {
		return nil, errors.New("sdk: dpop signer requires P-256 key")
	}
	xBytes := key.X.FillBytes(make([]byte, 32))
	yBytes := key.Y.FillBytes(make([]byte, 32))
	x := base64.RawURLEncoding.EncodeToString(xBytes)
	y := base64.RawURLEncoding.EncodeToString(yBytes)
	pubJWK := map[string]string{
		"crv": "P-256",
		"kty": "EC",
		"x":   x,
		"y":   y,
	}
	// RFC 7638 JWK thumbprint（键按字典序规范化）。
	canonical := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, x, y)
	sum := sha256.Sum256([]byte(canonical))
	return &DPoPSigner{
		key: key,
		jwk: pubJWK,
		jkt: base64.RawURLEncoding.EncodeToString(sum[:]),
	}, nil
}

// Thumbprint 返回 RFC 7638 SHA-256 公钥指纹（与 token 的 cnf.jkt 对应）。
func (s *DPoPSigner) Thumbprint() string {
	if s == nil {
		return ""
	}
	return s.jkt
}

// Proof 为指定 HTTP 方法与目标 URL 签发一次性 DPoP 证明；accessToken 非空时附带 ath 声明。
func (s *DPoPSigner) Proof(method, rawURL, accessToken string) (string, error) {
	if s == nil || s.key == nil {
		return "", errors.New("sdk: dpop signer not initialized")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("sdk: invalid dpop target url")
	}
	// RFC 9449 §4.2: htu 不含 query 与 fragment。
	htu := (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()

	jtiBytes := make([]byte, 16)
	if _, err := rand.Read(jtiBytes); err != nil {
		return "", err
	}
	header := map[string]any{
		"typ": "dpop+jwt",
		"alg": "ES256",
		"jwk": s.jwk,
	}
	payload := map[string]any{
		"jti": hex.EncodeToString(jtiBytes),
		"htm": strings.ToUpper(strings.TrimSpace(method)),
		"htu": htu,
		"iat": time.Now().UTC().Unix(),
	}
	if accessToken != "" {
		ath := sha256.Sum256([]byte(accessToken))
		payload["ath"] = base64.RawURLEncoding.EncodeToString(ath[:])
	}
	hBytes, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	pBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hBytes) + "." + base64.RawURLEncoding.EncodeToString(pBytes)
	digest := sha256.Sum256([]byte(signingInput))
	r, sigS, err := ecdsa.Sign(rand.Reader, s.key, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	sigS.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
