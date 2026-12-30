package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

const BackChannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// LogoutTokenClaims 是 OIDC Back-Channel Logout 的最小标准事实。
// 它不使用 token_use/nonce，也不代替 IAM 本地的权威撤销。
type LogoutTokenClaims struct {
	Issuer, Subject, ClientID, SessionID, JTI, TenantID string
	IssuedAt, Expires                                   int64
}

// SignLogoutToken 用当前签名密钥生成 RP 可本地验签的 logout token。
func (m *KeyManager) SignLogoutToken(c LogoutTokenClaims, ttl time.Duration) (string, error) {
	if err := m.EnsureTenantKey(context.Background(), c.TenantID); err != nil {
		return "", err
	}
	_, key, err := m.CurrentKey(c.TenantID)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	if c.Issuer == "" {
		c.Issuer = m.IssuerForTenant(c.TenantID)
	}
	if c.IssuedAt == 0 {
		c.IssuedAt = now.Unix()
	}
	if c.Expires == 0 {
		c.Expires = now.Add(ttl).Unix()
	}
	if c.JTI == "" {
		return "", errors.New("oidc: logout token jti is required")
	}
	tok := jwt.New()
	values := map[string]any{
		"iss": c.Issuer, "sub": c.Subject, "aud": []string{c.ClientID},
		"iat": c.IssuedAt, "exp": c.Expires, "jti": c.JTI,
		"events": map[string]any{BackChannelLogoutEvent: map[string]any{}},
	}
	if c.SessionID != "" {
		values["sid"] = c.SessionID
	}
	if c.TenantID != "" {
		values["tid"] = c.TenantID
	}
	for k, v := range values {
		if err := tok.Set(k, v); err != nil {
			return "", err
		}
	}
	headers := jws.NewHeaders()
	_ = headers.Set("typ", "JWT")
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), key, jws.WithProtectedHeaders(headers)))
	if err != nil {
		return "", err
	}
	return string(signed), nil
}

// VerifyLogoutToken 验证 Back-Channel logout token：签名、issuer、audience、
// 事件类型、no nonce 与 jti/iat/expires。RP 可据此关闭自己的本地会话。
func (m *KeyManager) VerifyLogoutToken(ctx context.Context, token, expectedClientID string) (LogoutTokenClaims, error) {
	var out LogoutTokenClaims
	parts := splitToken(token)
	if len(parts) != 3 {
		return out, errors.New("oidc: invalid logout token format")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return out, err
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return out, err
	}
	if header.Alg != "RS256" || header.Typ != "JWT" {
		return out, errors.New("oidc: unexpected logout token header")
	}
	// tid 仅作选择租户密钥环的索引提示；篡改会导致该环内 kid 不存在而拒绝。
	var hint struct {
		TenantID string `json:"tid"`
	}
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(pb, &hint); err != nil {
		return out, err
	}
	if err := m.refreshKeyForVerify(ctx, hint.TenantID, header.Kid); err != nil {
		return out, err
	}
	set := m.publicSetForTenant(hint.TenantID, header.Kid)
	if set.Len() == 0 {
		return out, errors.New("oidc: unknown logout token kid for tenant")
	}
	tok, err := jwt.Parse([]byte(token), jwt.WithKeySet(set), jwt.WithValidate(true))
	if err != nil {
		return out, err
	}
	_ = tok.Get("iss", &out.Issuer)
	_ = tok.Get("sub", &out.Subject)
	_ = tok.Get("sid", &out.SessionID)
	_ = tok.Get("tid", &out.TenantID)
	_ = tok.Get("jti", &out.JTI)
	if issuedAt, ok := tok.IssuedAt(); ok {
		out.IssuedAt = issuedAt.Unix()
	}
	if expires, ok := tok.Expiration(); ok {
		out.Expires = expires.Unix()
	}
	aud, _ := tok.Audience()
	if expectedClientID == "" || len(aud) != 1 || aud[0] != expectedClientID {
		return out, fmt.Errorf("oidc: logout token audience mismatch")
	}
	if out.Issuer == "" || out.Issuer != m.IssuerForTenant(out.TenantID) {
		return out, fmt.Errorf("oidc: unexpected logout token issuer %q", out.Issuer)
	}
	if out.JTI == "" || out.Subject == "" || out.IssuedAt <= 0 {
		return out, errors.New("oidc: logout token missing required claims")
	}
	var events map[string]any
	if err := tok.Get("events", &events); err != nil {
		return out, errors.New("oidc: logout token missing events")
	}
	if _, ok := events[BackChannelLogoutEvent]; !ok {
		return out, errors.New("oidc: logout token missing back-channel event")
	}
	var nonce string
	if err := tok.Get("nonce", &nonce); err == nil && nonce != "" {
		return out, errors.New("oidc: logout token must not carry nonce")
	}
	_ = ctx
	return out, nil
}
