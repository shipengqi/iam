package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/iam-platform/iam/packages/go/domain"
	alipay "github.com/smartwalle/alipay/v3"
)

const (
	wechatMPAuthURL  = "https://open.weixin.qq.com/connect/oauth2/authorize"
	wechatWebAuthURL = "https://open.weixin.qq.com/connect/qrconnect"
	wechatAPIBaseURL = "https://api.weixin.qq.com"

	alipayAuthURL        = "https://openauth.alipay.com/oauth2/publicAppAuthorize.htm"
	alipaySandboxAuthURL = "https://openauth.alipaydev.com/oauth2/publicAppAuthorize.htm"
)

// WeChatMPProvider 是微信公众号网页授权登录（snsapi_userinfo）。
type WeChatMPProvider struct{ plainCallback }

func (WeChatMPProvider) Type() string { return "wechat_mp" }

func (p WeChatMPProvider) Begin(ctx context.Context, _ *domain.IdentityProvider, cfg domain.IdPConfig, callbackURL, state string, _ *StateData) (BeginResult, error) {
	if cfg.WeChatMP == nil || cfg.WeChatMP.AppID == "" || cfg.WeChatMP.AppSecret == "" {
		return BeginResult{}, errors.New("federation: wechat_mp app_id and app_secret are required")
	}
	authURL := cfg.WeChatMP.AuthURL
	if authURL == "" {
		authURL = wechatMPAuthURL
	}
	scope := cfg.WeChatMP.Scope
	if scope == "" {
		scope = "snsapi_userinfo"
	}
	return weChatBegin(authURL, cfg.WeChatMP.AppID, callbackURL, scope, state)
}

func (p WeChatMPProvider) Authenticate(ctx context.Context, _ *domain.IdentityProvider, cfg domain.IdPConfig, _ string, req *http.Request, _ StateData) (*domain.FederatedIdentity, error) {
	if cfg.WeChatMP == nil {
		return nil, errors.New("federation: wechat_mp config missing")
	}
	code := req.URL.Query().Get("code")
	if code == "" {
		return nil, errors.New("federation: missing wechat authorization code")
	}
	apiBase := cfg.WeChatMP.APIBaseURL
	if apiBase == "" {
		apiBase = wechatAPIBaseURL
	}
	scope := cfg.WeChatMP.Scope
	if scope == "" {
		scope = "snsapi_userinfo"
	}
	return weChatAuthenticate(ctx, req.Context(), apiBase, cfg.WeChatMP.AppID, cfg.WeChatMP.AppSecret, code, scope, cfg)
}

// WeChatWebProvider 是微信开放平台网站扫码登录。
type WeChatWebProvider struct{ plainCallback }

func (WeChatWebProvider) Type() string { return "wechat_web" }

func (p WeChatWebProvider) Begin(ctx context.Context, _ *domain.IdentityProvider, cfg domain.IdPConfig, callbackURL, state string, _ *StateData) (BeginResult, error) {
	if cfg.WeChatWeb == nil || cfg.WeChatWeb.AppID == "" || cfg.WeChatWeb.AppSecret == "" {
		return BeginResult{}, errors.New("federation: wechat_web app_id and app_secret are required")
	}
	authURL := cfg.WeChatWeb.AuthURL
	if authURL == "" {
		authURL = wechatWebAuthURL
	}
	scope := cfg.WeChatWeb.Scope
	if scope == "" {
		scope = "snsapi_login"
	}
	return weChatBegin(authURL, cfg.WeChatWeb.AppID, callbackURL, scope, state)
}

func (p WeChatWebProvider) Authenticate(ctx context.Context, _ *domain.IdentityProvider, cfg domain.IdPConfig, _ string, req *http.Request, _ StateData) (*domain.FederatedIdentity, error) {
	if cfg.WeChatWeb == nil {
		return nil, errors.New("federation: wechat_web config missing")
	}
	code := req.URL.Query().Get("code")
	if code == "" {
		return nil, errors.New("federation: missing wechat authorization code")
	}
	apiBase := cfg.WeChatWeb.APIBaseURL
	if apiBase == "" {
		apiBase = wechatAPIBaseURL
	}
	scope := cfg.WeChatWeb.Scope
	if scope == "" {
		scope = "snsapi_login"
	}
	return weChatAuthenticate(ctx, req.Context(), apiBase, cfg.WeChatWeb.AppID, cfg.WeChatWeb.AppSecret, code, scope, cfg)
}

func weChatBegin(authURL, appID, callbackURL, scope, state string) (BeginResult, error) {
	u, err := url.Parse(authURL)
	if err != nil {
		return BeginResult{}, err
	}
	q := u.Query()
	q.Set("appid", appID)
	q.Set("redirect_uri", callbackURL)
	q.Set("response_type", "code")
	q.Set("scope", scope)
	q.Set("state", state)
	u.RawQuery = q.Encode()
	// 微信要求授权 URL 带 #wechat_redirect 片段，用于客户端识别跳转。
	u.Fragment = "wechat_redirect"
	return BeginResult{RedirectURL: u.String()}, nil
}

func weChatGetJSON(ctx context.Context, rawURL string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := federationHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderBodyBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("federation: wechat api status %d", resp.StatusCode)
	}
	var data map[string]any
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, err
	}
	if code, ok := data["errcode"]; ok && fmt.Sprint(code) != "0" {
		return nil, fmt.Errorf("federation: wechat api error %v: %v", code, data["errmsg"])
	}
	return data, nil
}

func weChatAuthenticate(ctx, reqCtx context.Context, apiBase, appID, secret, code, scope string, cfg domain.IdPConfig) (*domain.FederatedIdentity, error) {
	q := url.Values{}
	q.Set("appid", appID)
	q.Set("secret", secret)
	q.Set("code", code)
	q.Set("grant_type", "authorization_code")
	tokenURL := strings.TrimSuffix(apiBase, "/") + "/sns/oauth2/access_token?" + q.Encode()
	token, err := weChatGetJSON(ctx, tokenURL)
	if err != nil {
		return nil, err
	}
	openID := fmt.Sprint(token["openid"])
	if openID == "" || openID == "<nil>" {
		return nil, errors.New("federation: wechat token has no openid")
	}
	accessToken := fmt.Sprint(token["access_token"])
	if accessToken == "" || accessToken == "<nil>" {
		return nil, errors.New("federation: wechat token has no access_token")
	}
	claims := map[string]any{
		"openid": openID, "unionid": token["unionid"], "scope": token["scope"],
	}
	// snsapi_base 只能拿到 openid；跳过 userinfo 请求。
	if scope != "snsapi_base" {
		uq := url.Values{}
		uq.Set("access_token", accessToken)
		uq.Set("openid", openID)
		uq.Set("lang", "zh_CN")
		profile, err := weChatGetJSON(reqCtx, strings.TrimSuffix(apiBase, "/")+"/sns/userinfo?"+uq.Encode())
		if err != nil {
			return nil, err
		}
		// 保留 userinfo 全部字段，便于租户通过 ClaimMapping 映射自有属性。
		for key, value := range profile {
			if key == "errcode" || key == "errmsg" {
				continue
			}
			claims[key] = value
		}
	}
	unionID := fmt.Sprint(claims["unionid"])
	subject := unionID
	if unionID == "" || unionID == "<nil>" {
		// 没有 unionid 时按 openid 绑定，provider key 需带应用维度。
		subject = openID
	}
	claims["sub"] = subject
	return &domain.FederatedIdentity{
		Subject:     claim(claims, cfg.Mapping.Subject, "sub"),
		Email:       claim(claims, cfg.Mapping.Email, "email"),
		Phone:       claim(claims, cfg.Mapping.Phone, "phone"),
		DisplayName: claim(claims, cfg.Mapping.DisplayName, "nickname"),
		Groups:      groupsClaim(claims, cfg.Mapping.Groups), Claims: stringMap(claims),
	}, nil
}

// AlipayProvider 是支付宝网站登录（RSA2 签名由 alipay SDK 完成）。
type AlipayProvider struct{ plainCallback }

func (AlipayProvider) Type() string { return "alipay" }

func alipayClient(cfg *domain.AlipayIdPConfig) (*alipay.Client, error) {
	if cfg == nil || cfg.AppID == "" || cfg.PrivateKey == "" {
		return nil, errors.New("federation: alipay app_id and private_key are required")
	}
	// 证书只接受内容：路径字段会让租户配置变成任意文件读取入口，这里一律拒绝，
	// 与 admin-apiserver 的写入校验形成两道独立防线（ADMIN-10）。
	if cfg.AppCertPath != "" || cfg.AlipayPublicCertPath != "" || cfg.AlipayRootCertPath != "" {
		return nil, errors.New("federation: alipay certificate paths are not supported; submit certificate content")
	}
	opts := make([]alipay.OptionFunc, 0, 4)
	// 支付宝 SDK 未注入客户端时退化为 http.DefaultClient（无超时）：
	// 必须显式给它一个带超时的客户端，否则网关不响应会挂住请求。
	opts = append(opts, alipay.WithHTTPClient(federationHTTPClient))
	if cfg.Gateway != "" {
		if cfg.Sandbox {
			opts = append(opts, alipay.WithSandboxGateway(cfg.Gateway))
		} else {
			opts = append(opts, alipay.WithProductionGateway(cfg.Gateway))
		}
	}
	client, err := alipay.New(cfg.AppID, cfg.PrivateKey, !cfg.Sandbox, opts...)
	if err != nil {
		return nil, err
	}
	if cfg.AlipayPublicKey != "" {
		if err := client.LoadAliPayPublicKey(cfg.AlipayPublicKey); err != nil {
			return nil, err
		}
	}
	if cfg.AppCert != "" {
		if err := client.LoadAppCertPublicKey(cfg.AppCert); err != nil {
			return nil, err
		}
	}
	if cfg.AlipayPublicCert != "" {
		if err := client.LoadAlipayCertPublicKey(cfg.AlipayPublicCert); err != nil {
			return nil, err
		}
	}
	if cfg.AlipayRootCert != "" {
		if err := client.LoadAliPayRootCert(cfg.AlipayRootCert); err != nil {
			return nil, err
		}
	}
	return client, nil
}

func (p AlipayProvider) Begin(_ context.Context, _ *domain.IdentityProvider, cfg domain.IdPConfig, callbackURL, state string, _ *StateData) (BeginResult, error) {
	if cfg.Alipay == nil || cfg.Alipay.AppID == "" || cfg.Alipay.PrivateKey == "" {
		return BeginResult{}, errors.New("federation: alipay app_id and private_key are required")
	}
	authURL := cfg.Alipay.AuthURL
	if authURL == "" {
		authURL = alipayAuthURL
		if cfg.Alipay.Sandbox {
			authURL = alipaySandboxAuthURL
		}
	}
	u, err := url.Parse(authURL)
	if err != nil {
		return BeginResult{}, err
	}
	scope := cfg.Alipay.Scope
	if scope == "" {
		scope = "auth_user"
	}
	q := u.Query()
	q.Set("app_id", cfg.Alipay.AppID)
	q.Set("scope", scope)
	q.Set("redirect_uri", callbackURL)
	q.Set("response_type", "code")
	q.Set("state", state)
	u.RawQuery = q.Encode()
	return BeginResult{RedirectURL: u.String()}, nil
}

func (p AlipayProvider) Authenticate(ctx context.Context, _ *domain.IdentityProvider, cfg domain.IdPConfig, _ string, req *http.Request, _ StateData) (*domain.FederatedIdentity, error) {
	if cfg.Alipay == nil {
		return nil, errors.New("federation: alipay config missing")
	}
	client, err := alipayClient(cfg.Alipay)
	if err != nil {
		return nil, err
	}
	authCode := req.URL.Query().Get("auth_code")
	if authCode == "" {
		authCode = req.URL.Query().Get("code")
	}
	if authCode == "" {
		return nil, errors.New("federation: missing alipay auth_code")
	}
	token, err := client.SystemOauthToken(ctx, alipay.SystemOauthToken{
		GrantType: "authorization_code", Code: authCode,
	})
	if err != nil {
		return nil, err
	}
	if token.IsFailure() {
		return nil, fmt.Errorf("federation: alipay token error: %s", token.Error.Msg)
	}
	var info *alipay.UserInfoShareRsp
	// scope=auth_base 仅授权静默获取 user_id/open_id，支付宝不允许调 UserInfoShare。
	if !strings.EqualFold(strings.TrimSpace(cfg.Alipay.Scope), "auth_base") {
		info, err = client.UserInfoShare(ctx, alipay.UserInfoShare{AuthToken: token.AccessToken})
		if err != nil {
			return nil, err
		}
		// 业务失败（令牌失效、权限不足等）同样以 HTTP 200 返回，只能靠响应体判定：
		// 不检查就会把空档案当成成功身份交付（AUTH-32）。
		if info.IsFailure() {
			return nil, fmt.Errorf("federation: alipay userinfo error: %s", info.Error.Msg)
		}
	}
	subject := token.UserId
	if subject == "" && info != nil {
		subject = info.UserId
	}
	if subject == "" {
		subject = token.OpenId
	}
	if subject == "" {
		return nil, errors.New("federation: alipay response has no user_id or open_id")
	}
	claims := map[string]any{
		"sub": subject, "user_id": token.UserId, "union_id": token.UnionId,
		"open_id": token.OpenId,
	}
	if info != nil {
		if claims["user_id"] == "" {
			claims["user_id"] = info.UserId
		}
		claims["nick_name"] = info.NickName
		claims["user_name"] = info.Username
		claims["mobile"] = info.Mobile
		claims["avatar"] = info.Avatar
	}
	return &domain.FederatedIdentity{
		Subject:     claim(claims, cfg.Mapping.Subject, "sub"),
		Email:       claim(claims, cfg.Mapping.Email, "email"),
		Phone:       claim(claims, cfg.Mapping.Phone, "mobile"),
		DisplayName: claim(claims, cfg.Mapping.DisplayName, "nick_name", "user_name"),
		Groups:      groupsClaim(claims, cfg.Mapping.Groups), Claims: stringMap(claims),
	}, nil
}

var (
	_ Provider = WeChatMPProvider{}
	_ Provider = WeChatWebProvider{}
	_ Provider = AlipayProvider{}
)
