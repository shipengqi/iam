package federation

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	saml "github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	caslib "github.com/go-cas/cas"
	ldap "github.com/go-ldap/ldap/v3"
	"github.com/iam-platform/iam/packages/go/domain"
	fedbinding "github.com/iam-platform/iam/packages/go/platform/federation"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/response"
	sdk "github.com/iam-platform/iam/packages/go/sdk"
	"golang.org/x/oauth2"
	oauthgithub "golang.org/x/oauth2/github"
)

// 外部 IdP 调用的统一预算：上游不响应时，没有上限的 http.DefaultClient
// 会把 auth-service 的请求 goroutine 永久挂住（AUTH-20）。
const (
	federationHTTPTimeout = 10 * time.Second
	maxProviderBodyBytes  = 1 << 20
)

// ldapTimeout 是 LDAP 建连与每次操作的超时。它是变量只为让测试能压到毫秒级，
// 生产装配不改写它。
var ldapTimeout = 10 * time.Second

// federationHTTPClient 是全部外部 IdP（CAS、GitHub、微信、支付宝）共用的
// 出站客户端：一个超时预算、一处可替换，不再散落 http.DefaultClient。
var federationHTTPClient = &http.Client{Timeout: federationHTTPTimeout}

// BeginResult 是开始一次联邦认证需要的客户端动作。
type BeginResult struct {
	RedirectURL string            `json:"redirect_url,omitempty"`
	Method      string            `json:"method,omitempty"`
	FormFields  map[string]string `json:"form_fields,omitempty"`
}

// Provider 是各外部身份协议的统一适配器。
//
// CallbackURL 由适配器自己拥有：只有 CAS 需要把 state 挂到回调 URL 上，
// 因此除 CAS 外的适配器统一使用 plainCallback，调用方不再重复这一协议细节。
type Provider interface {
	Type() string
	CallbackURL(base, state string) string
	Begin(ctx context.Context, provider *domain.IdentityProvider, cfg domain.IdPConfig, callbackURL, state string, stateData *StateData) (BeginResult, error)
	Authenticate(ctx context.Context, provider *domain.IdentityProvider, cfg domain.IdPConfig, callbackURL string, req *http.Request, stateData StateData) (*domain.FederatedIdentity, error)
}

// plainCallback 是绝大多数协议的回调 URL 策略：base 即最终 URL。
type plainCallback struct{}

func (plainCallback) CallbackURL(base, _ string) string { return base }

func randomToken(bytes int) string {
	buf := make([]byte, bytes)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func claim(claims map[string]any, mapping string, fallbacks ...string) string {
	keys := make([]string, 0, len(fallbacks)+1)
	if mapping != "" {
		keys = append(keys, mapping)
	}
	keys = append(keys, fallbacks...)
	for _, key := range keys {
		if key == "" {
			continue
		}
		v, ok := claims[key]
		if !ok || v == nil {
			continue
		}
		if list, ok := v.([]string); ok {
			for _, item := range list {
				if s := strings.TrimSpace(item); s != "" {
					return s
				}
			}
			continue
		}
		if s := strings.TrimSpace(fmt.Sprint(v)); s != "" {
			return s
		}
	}
	return ""
}

func groupsClaim(claims map[string]any, key string) []string {
	if key == "" {
		key = "groups"
	}
	raw, ok := claims[key]
	if !ok {
		return nil
	}
	switch value := raw.(type) {
	case []string:
		return value
	case []any:
		out := make([]string, 0, len(value))
		for _, item := range value {
			out = append(out, fmt.Sprint(item))
		}
		return out
	case string:
		return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ';' })
	}
	return nil
}

// OIDCProvider 支持标准 OIDC 社交 IdP（Google、企业微信、Keycloak 等）。
type OIDCProvider struct {
	plainCallback
	discovery *oidcDiscoveryCache
}

// newOIDCProvider 构造持有 discovery 缓存的适配器。装配层只构造一个，
// 让同一份 IdP 配置在 TTL 内复用同一次 discovery。
func newOIDCProvider() *OIDCProvider {
	return &OIDCProvider{discovery: newOIDCDiscoveryCache(oidcDiscoveryTTL)}
}

// sharedOIDCDiscovery 是零值 OIDCProvider（测试直接构造）使用的进程级缓存：
// 行为与装配层一致，避免测试路径悄悄绕过缓存、掩盖真实开销。
var sharedOIDCDiscovery = newOIDCDiscoveryCache(oidcDiscoveryTTL)

func (p *OIDCProvider) cache() *oidcDiscoveryCache {
	if p != nil && p.discovery != nil {
		return p.discovery
	}
	return sharedOIDCDiscovery
}

// client 是 OIDC discovery 的唯一入口：Begin 与 Authenticate 都经它取客户端，
// 因此一次登录不再各打一遍 well-known。
func (p *OIDCProvider) client(ctx context.Context, cfg domain.IdPConfig, callbackURL string) (*sdk.Client, error) {
	if cfg.OIDC == nil {
		return nil, errors.New("federation: oidc config missing")
	}
	return p.cache().client(ctx, sdk.Config{
		Issuer: cfg.OIDC.Issuer, ClientID: cfg.OIDC.ClientID,
		ClientSecret: cfg.OIDC.ClientSecret, RedirectURI: callbackURL,
	})
}

func (p *OIDCProvider) Type() string { return "oidc" }

func (p *OIDCProvider) Begin(ctx context.Context, _ *domain.IdentityProvider, cfg domain.IdPConfig, callbackURL, state string, stateData *StateData) (BeginResult, error) {
	if cfg.OIDC == nil || cfg.OIDC.Issuer == "" {
		return BeginResult{}, errors.New("federation: oidc issuer is required")
	}
	verifier := randomToken(32)
	sum := sha256.Sum256([]byte(verifier))
	stateData.CodeVerifier = verifier
	stateData.Nonce = randomToken(16)
	client, err := p.client(ctx, cfg, callbackURL)
	if err != nil {
		return BeginResult{}, err
	}
	authURL := client.AuthCodeURL(state, base64.RawURLEncoding.EncodeToString(sum[:]), stateData.Nonce)
	if len(cfg.OIDC.Scopes) > 0 {
		u, err := url.Parse(authURL)
		if err != nil {
			return BeginResult{}, err
		}
		q := u.Query()
		q.Set("scope", strings.Join(cfg.OIDC.Scopes, " "))
		q.Set("nonce", stateData.Nonce)
		u.RawQuery = q.Encode()
		authURL = u.String()
	}
	return BeginResult{RedirectURL: authURL}, nil
}

func (p *OIDCProvider) Authenticate(ctx context.Context, _ *domain.IdentityProvider, cfg domain.IdPConfig, callbackURL string, req *http.Request, stateData StateData) (*domain.FederatedIdentity, error) {
	code := req.URL.Query().Get("code")
	if code == "" {
		return nil, errors.New("federation: missing authorization code")
	}
	client, err := p.client(ctx, cfg, callbackURL)
	if err != nil {
		return nil, err
	}
	tokens, err := client.Exchange(ctx, code, stateData.CodeVerifier, stateData.Nonce)
	if err != nil {
		return nil, err
	}
	claims := map[string]any{}
	for k, v := range tokens.IDTokenClaims {
		claims[k] = v
	}
	userinfoClaims, uiErr := client.Userinfo(ctx, tokens.AccessToken, tokens.IDTokenSubject)
	if uiErr != nil {
		// 仅当上游 Discovery 确实未声明 userinfo_endpoint（OIDC 仅 ID Token 模式）且
		// 已验签 ID Token 携带 sub 时才回落到 ID Token claims；userinfo 报错或 subject 不一致必须 fail-closed。
		if !errors.Is(uiErr, sdk.ErrNoUserinfoEndpoint) || tokens.IDTokenSubject == "" || len(claims) == 0 {
			return nil, uiErr
		}
	} else {
		for k, v := range userinfoClaims {
			claims[k] = v
		}
	}
	subject := claim(claims, cfg.Mapping.Subject, "sub")
	if subject == "" {
		return nil, errors.New("federation: oidc identity has no subject")
	}
	return &domain.FederatedIdentity{
		Subject: subject, Email: claim(claims, cfg.Mapping.Email, "email"),
		Phone:       claim(claims, cfg.Mapping.Phone, "phone_number"),
		DisplayName: claim(claims, cfg.Mapping.DisplayName, "name"),
		Groups:      groupsClaim(claims, cfg.Mapping.Groups), Claims: stringMap(claims),
	}, nil
}

func stringMap(claims map[string]any) map[string]string {
	out := make(map[string]string, len(claims))
	for key, value := range claims {
		if value == nil {
			continue
		}
		if list, ok := value.([]string); ok {
			out[key] = strings.Join(list, ",")
			continue
		}
		out[key] = fmt.Sprint(value)
	}
	return out
}

// GitHubProvider 是 GitHub OAuth2 登录（基于 golang.org/x/oauth2）。
type GitHubProvider struct{ plainCallback }

func (GitHubProvider) Type() string { return "github" }

func (p GitHubProvider) oauthConfig(cfg domain.IdPConfig, callbackURL string) (*oauth2.Config, error) {
	if cfg.GitHub == nil || cfg.GitHub.ClientID == "" {
		return nil, errors.New("federation: github client_id is required")
	}
	endpoint := oauthgithub.Endpoint
	if cfg.GitHub.AuthURL != "" {
		endpoint.AuthURL = cfg.GitHub.AuthURL
	}
	if cfg.GitHub.TokenURL != "" {
		endpoint.TokenURL = cfg.GitHub.TokenURL
	}
	scopes := cfg.GitHub.Scopes
	if len(scopes) == 0 {
		scopes = []string{"read:user", "user:email"}
	}
	return &oauth2.Config{
		ClientID: cfg.GitHub.ClientID, ClientSecret: cfg.GitHub.ClientSecret,
		Endpoint: endpoint, RedirectURL: callbackURL, Scopes: scopes,
	}, nil
}

func (p GitHubProvider) Begin(ctx context.Context, _ *domain.IdentityProvider, cfg domain.IdPConfig, callbackURL, state string, _ *StateData) (BeginResult, error) {
	oauthCfg, err := p.oauthConfig(cfg, callbackURL)
	if err != nil {
		return BeginResult{}, err
	}
	return BeginResult{RedirectURL: oauthCfg.AuthCodeURL(state)}, nil
}

func (p GitHubProvider) Authenticate(ctx context.Context, _ *domain.IdentityProvider, cfg domain.IdPConfig, callbackURL string, req *http.Request, _ StateData) (*domain.FederatedIdentity, error) {
	oauthCfg, err := p.oauthConfig(cfg, callbackURL)
	if err != nil {
		return nil, err
	}
	code := req.URL.Query().Get("code")
	if code == "" {
		return nil, errors.New("federation: missing authorization code")
	}
	// oauth2 从 context 取 HTTP 客户端：不注入就会用 http.DefaultClient
	// （无超时），换码与后续 API 调用都可能永久阻塞。
	ctx = context.WithValue(ctx, oauth2.HTTPClient, federationHTTPClient)
	token, err := oauthCfg.Exchange(ctx, code)
	if err != nil {
		return nil, err
	}
	base := cfg.GitHub.APIURL
	if base == "" {
		base = "https://api.github.com"
	}
	client := oauthCfg.Client(ctx, token)
	fetch := func(path string) (map[string]any, error) {
		resp, err := client.Get(strings.TrimSuffix(base, "/") + path)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("federation: github api status %d", resp.StatusCode)
		}
		var data map[string]any
		dec := json.NewDecoder(io.LimitReader(resp.Body, maxProviderBodyBytes))
		// 保留 JSON 整数原始字面量，防止 GitHub 用户 ID >= 1,000,000 按 float64 格式化成科学计数法。
		dec.UseNumber()
		if err := dec.Decode(&data); err != nil {
			return nil, err
		}
		return data, nil
	}
	profile, err := fetch("/user")
	if err != nil {
		return nil, err
	}
	subject := claim(profile, "", "id", "login")
	if subject == "" {
		return nil, errors.New("federation: github profile missing id and login")
	}
	email := claim(profile, "", "email")
	if email == "" {
		email = p.primaryEmail(ctx, client, strings.TrimSuffix(base, "/")+"/user/emails")
	}
	claims := map[string]any{
		"sub": subject, "login": profile["login"], "email": email,
		"name": profile["name"], "avatar_url": profile["avatar_url"],
	}
	return &domain.FederatedIdentity{
		Subject:     subject,
		Email:       claim(claims, cfg.Mapping.Email, "email"),
		Phone:       claim(claims, cfg.Mapping.Phone, "phone"),
		DisplayName: claim(claims, cfg.Mapping.DisplayName, "name", "login"),
		Groups:      groupsClaim(claims, cfg.Mapping.Groups), Claims: stringMap(claims),
	}, nil
}

// primaryEmail 读取 /user/emails 里标记为 primary 且已验证的邮箱。
//
// 失败一律返回空串而不是错误：邮箱只是可选属性，不该让整次登录失败。
// 但状态码必须检查——旧实现把任意响应体当邮箱列表解，上游 5xx 错误页
// 只要恰好是 JSON 数组，就会被写进用户档案。
// verified 同样必须检查：未验证邮箱的归属未经验证，按邮箱链接/建号会把它
// 当作已验证事实（AUTH-32）。
func (p GitHubProvider) primaryEmail(ctx context.Context, client *http.Client, endpoint string) string {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var list []map[string]any
	if json.NewDecoder(io.LimitReader(resp.Body, maxProviderBodyBytes)).Decode(&list) != nil {
		return ""
	}
	for _, item := range list {
		primary, ok := item["primary"].(bool)
		if !ok || !primary {
			continue
		}
		verified, ok := item["verified"].(bool)
		if !ok || !verified {
			continue
		}
		return fmt.Sprint(item["email"])
	}
	return ""
}

// CASProvider 是 CAS 2.0 客户端（票据校验由 go-cas/cas 完成）。
type CASProvider struct{}

func (CASProvider) Type() string { return "cas" }

// CallbackURL 保留 CAS 的 ?state= 约定：发起和校验 service 参数必须一致。
// 这是该 quirk 唯一的实现点，不再散落在五个入口里。
func (CASProvider) CallbackURL(base, state string) string {
	return base + "?state=" + url.QueryEscape(state)
}

func (p CASProvider) Begin(ctx context.Context, _ *domain.IdentityProvider, cfg domain.IdPConfig, callbackURL, state string, _ *StateData) (BeginResult, error) {
	if cfg.CAS == nil || cfg.CAS.BaseURL == "" {
		return BeginResult{}, errors.New("federation: cas base_url is required")
	}
	serviceURL := callbackURL
	if explicit := strings.TrimSpace(cfg.CAS.ServiceURL); explicit != "" {
		serviceURL = p.CallbackURL(explicit, state)
	}
	u, err := url.Parse(strings.TrimSuffix(cfg.CAS.BaseURL, "/") + "/login")
	if err != nil {
		return BeginResult{}, err
	}
	q := u.Query()
	q.Set("service", serviceURL)
	q.Set("state", state)
	u.RawQuery = q.Encode()
	return BeginResult{RedirectURL: u.String()}, nil
}

func (p CASProvider) Authenticate(ctx context.Context, _ *domain.IdentityProvider, cfg domain.IdPConfig, callbackURL string, req *http.Request, _ StateData) (*domain.FederatedIdentity, error) {
	if cfg.CAS == nil {
		return nil, errors.New("federation: cas config missing")
	}
	ticket := req.URL.Query().Get("ticket")
	if ticket == "" {
		return nil, errors.New("federation: missing CAS ticket")
	}
	serviceURL := callbackURL
	if explicit := strings.TrimSpace(cfg.CAS.ServiceURL); explicit != "" {
		serviceURL = p.CallbackURL(explicit, req.URL.Query().Get("state"))
	}
	u, err := url.Parse(strings.TrimSuffix(cfg.CAS.BaseURL, "/") + "/serviceValidate")
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("service", serviceURL)
	q.Set("ticket", ticket)
	u.RawQuery = q.Encode()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := federationHTTPClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderBodyBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("federation: cas validate status %d", resp.StatusCode)
	}
	result, err := caslib.ParseServiceResponse(body)
	if err != nil {
		return nil, err
	}
	if result.User == "" {
		return nil, errors.New("federation: cas response has no user")
	}
	claims := map[string]any{"sub": result.User}
	for key, values := range result.Attributes {
		if len(values) == 1 {
			claims[key] = values[0]
		} else if len(values) > 1 {
			claims[key] = values
		}
	}
	return &domain.FederatedIdentity{
		Subject:     claim(claims, cfg.Mapping.Subject, "sub"),
		Email:       claim(claims, cfg.Mapping.Email, "email"),
		Phone:       claim(claims, cfg.Mapping.Phone, "phone"),
		DisplayName: claim(claims, cfg.Mapping.DisplayName, "displayName"),
		Groups:      groupsClaim(claims, cfg.Mapping.Groups), Claims: stringMap(claims),
	}, nil
}

// dialLDAP 建连并让建连过程响应 ctx 取消。
//
// ldap.DialURL 不接收 context，只能由调用方在建连完成前放弃，并把迟到的连接
// 关掉——否则取消一次慢建连就泄漏一个连接。dialer 自身的超时保证建连 goroutine
// 一定会返回，不会无限堆积。
func dialLDAP(ctx context.Context, addr string) (*ldap.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type result struct {
		conn *ldap.Conn
		err  error
	}
	done := make(chan result, 1)
	go func() {
		conn, err := ldap.DialURL(addr, ldap.DialWithDialer(&net.Dialer{Timeout: ldapTimeout}))
		done <- result{conn: conn, err: err}
	}()
	select {
	case <-ctx.Done():
		go func() {
			if r := <-done; r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	case r := <-done:
		if r.err != nil {
			return nil, r.err
		}
		return r.conn, nil
	}
}

// LDAPProvider 通过 Bind 验证账号密码，再读取属性生成联邦身份。
type LDAPProvider struct{ plainCallback }

func (LDAPProvider) Type() string { return "ldap" }

func (p LDAPProvider) Begin(ctx context.Context, provider *domain.IdentityProvider, cfg domain.IdPConfig, callbackURL, state string, stateData *StateData) (BeginResult, error) {
	return BeginResult{}, errors.New("federation: ldap uses POST /login with username and password")
}

func (p LDAPProvider) Authenticate(ctx context.Context, _ *domain.IdentityProvider, cfg domain.IdPConfig, _ string, req *http.Request, _ StateData) (*domain.FederatedIdentity, error) {
	if cfg.LDAP == nil || cfg.LDAP.URL == "" {
		return nil, errors.New("federation: ldap config missing")
	}
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	// LDAP 是唯一在适配器里直接读 body 的协议，因此绕过了
	// httpsurface.DecodeJSON；请求体上限必须在这里独立生效，并且与那个入口
	// 一致地把「超限」和「格式非法」都归到 400，而不是让调用方看到 503。
	if err := json.NewDecoder(httpmiddleware.LimitBody(req.Body)).Decode(&in); err != nil {
		if httpmiddleware.IsBodyTooLarge(err) {
			return nil, response.NewAPIError(response.CodeValidation, "request body too large", nil)
		}
		return nil, response.NewAPIError(response.CodeValidation, "invalid JSON body", nil)
	}
	if in.Username == "" || in.Password == "" {
		return nil, response.NewAPIError(response.CodeValidation, "username and password are required", nil)
	}
	conn, err := dialLDAP(ctx, cfg.LDAP.URL)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// DialURL 不接收 context，建连之后的 Bind/Search 只能靠连接级超时兜底：
	// 没有它，一个接受连接却不回包的 LDAP 会让请求线程永久阻塞。
	conn.SetTimeout(ldapTimeout)
	if cfg.LDAP.BindDN != "" {
		if err := conn.Bind(cfg.LDAP.BindDN, cfg.LDAP.BindPassword); err != nil {
			return nil, err
		}
	}
	filter := cfg.LDAP.UserFilter
	if filter == "" {
		filter = "(uid=%s)"
	}
	filter = strings.ReplaceAll(filter, "%s", ldap.EscapeFilter(in.Username))
	// 默认拉取常见目录属性（含 Active Directory 的 sAMAccountName），并叠加配置的自定义属性名。
	attrs := ldapSearchAttrs(cfg)
	search, err := conn.Search(ldap.NewSearchRequest(
		cfg.LDAP.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter, attrs, nil,
	))
	if err != nil {
		return nil, err
	}
	if len(search.Entries) != 1 {
		return nil, response.NewAPIError(response.CodeUnauthorized, "invalid ldap credentials", nil)
	}
	entry := search.Entries[0]
	if err := conn.Bind(entry.DN, in.Password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return nil, response.NewAPIError(response.CodeUnauthorized, "invalid ldap credentials", nil)
		}
		return nil, err
	}
	attr := func(names ...string) string {
		for _, name := range names {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if value := entry.GetAttributeValue(name); value != "" {
				return value
			}
		}
		return ""
	}
	claims := map[string]any{}
	for _, a := range entry.Attributes {
		if len(a.Values) == 1 {
			claims[a.Name] = a.Values[0]
		} else if len(a.Values) > 1 {
			claims[a.Name] = a.Values
		}
	}
	subject := attr(cfg.Mapping.Subject, "uid", "sAMAccountName", "cn")
	if subject == "" {
		subject = in.Username
	}
	email := attr(cfg.LDAP.EmailAttr, cfg.Mapping.Email, "mail")
	phone := attr(cfg.LDAP.PhoneAttr, cfg.Mapping.Phone, "telephoneNumber")
	displayName := attr(cfg.LDAP.NameAttr, cfg.Mapping.DisplayName, "cn")
	claims["sub"] = subject
	if email != "" {
		claims["email"] = email
	}
	if phone != "" {
		claims["phone"] = phone
	}
	if displayName != "" {
		claims["name"] = displayName
	}
	if groups := entry.GetAttributeValues("memberOf"); len(groups) > 0 {
		claims["groups"] = groups
	}
	return &domain.FederatedIdentity{
		Subject:     subject,
		Email:       claim(claims, cfg.Mapping.Email, "email"),
		Phone:       claim(claims, cfg.Mapping.Phone, "phone"),
		DisplayName: claim(claims, cfg.Mapping.DisplayName, "name"),
		Groups:      groupsClaim(claims, cfg.Mapping.Groups), Claims: stringMap(claims),
	}, nil
}

func ldapSearchAttrs(cfg domain.IdPConfig) []string {
	seen := map[string]bool{}
	out := make([]string, 0, 12)
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	for _, name := range []string{"dn", "uid", "sAMAccountName", "cn", "mail", "telephoneNumber", "memberOf"} {
		add(name)
	}
	if cfg.LDAP != nil {
		add(cfg.LDAP.EmailAttr)
		add(cfg.LDAP.PhoneAttr)
		add(cfg.LDAP.NameAttr)
	}
	add(cfg.Mapping.Subject)
	add(cfg.Mapping.Email)
	add(cfg.Mapping.Phone)
	add(cfg.Mapping.DisplayName)
	add(cfg.Mapping.Groups)
	return out
}

// SAMLProvider 是 SAML 2.0 Service Provider（支持 Redirect 绑定发起与 POST ACS 响应）。
type SAMLProvider struct {
	plainCallback
	key  *rsa.PrivateKey
	cert *x509.Certificate
	// issuer 是本部署的对外基址，由 NewService 注入。SP 的 EntityID/ACS/SLO
	// 必须落在真实部署地址上：旧实现在配置缺 base_url 时回落到
	// http://localhost:18080，会把元数据与 ACS 地址发布成只在开发机可达。
	issuer string
	// replayCache 可选：配置后由 crewjam 在验签通过后记录 Assertion / LogoutRequest /
	// Artifact ID，拒绝重放。未配置时保持库的既有行为（不检查重放）。
	replayCache saml.AssertionReplayCache
}

// SetReplayCache 注入跨副本共享的重放缓存（生产使用 Redis 实现）。
// 构造后、开始服务前调用；nil 表示不启用重放检查。
func (p *SAMLProvider) SetReplayCache(cache saml.AssertionReplayCache) {
	if p != nil {
		p.replayCache = cache
	}
}

// LoadSAMLKeyPair 从 PEM 文件加载 SP 签名密钥；生产应配置以避免重启后元数据变化。
func LoadSAMLKeyPair(certFile, keyFile string) (*rsa.PrivateKey, *x509.Certificate, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, nil, err
	}
	certBlock, _ := pem.Decode(certPEM)
	keyBlock, _ := pem.Decode(keyPEM)
	if certBlock == nil || keyBlock == nil {
		return nil, nil, errors.New("federation: invalid SAML SP PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		parsed, parseErr := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if parseErr != nil {
			return nil, nil, err
		}
		var ok bool
		key, ok = parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, nil, errors.New("federation: SAML SP key is not RSA")
		}
	}
	return key, cert, nil
}

func NewSAMLProvider(key *rsa.PrivateKey, cert *x509.Certificate) (*SAMLProvider, error) {
	if key != nil && cert != nil {
		return &SAMLProvider{key: key, cert: cert}, nil
	}
	generated, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "IAM SAML Service Provider"},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &generated.PublicKey, generated)
	if err != nil {
		return nil, err
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &SAMLProvider{key: generated, cert: cert}, nil
}

func (p *SAMLProvider) Type() string { return "saml" }

// samlBaseURL 解析 SP 基址：租户显式配置的 base_url 优先，否则用本部署 issuer。
// 两者都缺失时返回错误而不是回落到 localhost——发布一个只在开发机可达的
// ACS 地址会让 IdP 把断言投递到错误位置（AUTH-32）。
func (p *SAMLProvider) samlBaseURL(cfg *domain.SAMLIdPConfig) (string, error) {
	if cfg != nil && cfg.BaseURL != "" {
		return strings.TrimSuffix(cfg.BaseURL, "/"), nil
	}
	if base := strings.TrimSuffix(p.issuer, "/"); base != "" {
		return base, nil
	}
	return "", errors.New("federation: saml base_url or issuer is required")
}

func (p *SAMLProvider) serviceProvider(provider *domain.IdentityProvider, cfg domain.IdPConfig) (*saml.ServiceProvider, error) {
	if cfg.SAML == nil || cfg.SAML.MetadataXML == "" {
		return nil, errors.New("federation: saml metadata_xml is required")
	}
	metadata, err := samlsp.ParseMetadata([]byte(cfg.SAML.MetadataXML))
	if err != nil {
		return nil, err
	}
	if explicit := strings.TrimSpace(cfg.SAML.EntityID); explicit != "" &&
		strings.TrimSpace(metadata.EntityID) != "" && explicit != strings.TrimSpace(metadata.EntityID) {
		return nil, fedbinding.ErrSourceInvalid
	}
	base, err := p.samlBaseURL(cfg.SAML)
	if err != nil {
		return nil, err
	}
	prefix := base
	if provider != nil && strings.TrimSpace(provider.TenantID) != "" {
		prefix = base + "/t/" + url.PathEscape(provider.TenantID)
	}
	metadataURL, err := url.Parse(fmt.Sprintf("%s/saml/%s/metadata", prefix, url.PathEscape(provider.Key)))
	if err != nil {
		return nil, err
	}
	acsURL, err := url.Parse(fmt.Sprintf("%s/saml/%s/acs", prefix, url.PathEscape(provider.Key)))
	if err != nil {
		return nil, err
	}
	sloURL, err := url.Parse(fmt.Sprintf("%s/saml/%s/slo", prefix, url.PathEscape(provider.Key)))
	if err != nil {
		return nil, err
	}
	sp := &saml.ServiceProvider{
		EntityID: prefix + "/saml/" + url.PathEscape(provider.Key),
		Key:      p.key, Certificate: p.cert,
		MetadataURL: *metadataURL, AcsURL: *acsURL, SloURL: *sloURL,
		IDPMetadata:                metadata,
		AllowInsecureSOAPEndpoints: cfg.SAML.AllowInsecureSOAPEndpoints,
		ReplayCache:                p.replayCache,
	}
	if format := strings.TrimSpace(cfg.SAML.NameIDFormat); format != "" {
		sp.AuthnNameIDFormat = saml.NameIDFormat(format)
	}
	if cfg.SAML.SignatureVerification {
		sp.RejectSHA1Signatures = true
	}
	return sp, nil
}

func (p *SAMLProvider) Begin(ctx context.Context, provider *domain.IdentityProvider, cfg domain.IdPConfig, _ string, state string, stateData *StateData) (BeginResult, error) {
	sp, err := p.serviceProvider(provider, cfg)
	if err != nil {
		return BeginResult{}, err
	}
	if redirectLoc := sp.GetSSOBindingLocation(saml.HTTPRedirectBinding); redirectLoc != "" {
		authReq, err := sp.MakeAuthenticationRequest(redirectLoc, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
		if err != nil {
			return BeginResult{}, err
		}
		stateData.RequestID = authReq.ID
		u, err := authReq.Redirect(state, sp)
		if err != nil {
			return BeginResult{}, err
		}
		return BeginResult{RedirectURL: u.String()}, nil
	}
	if postLoc := sp.GetSSOBindingLocation(saml.HTTPPostBinding); postLoc != "" {
		authReq, err := sp.MakeAuthenticationRequest(postLoc, saml.HTTPPostBinding, saml.HTTPPostBinding)
		if err != nil {
			return BeginResult{}, err
		}
		stateData.RequestID = authReq.ID
		xmlBytes, err := xml.Marshal(authReq)
		if err != nil {
			return BeginResult{}, err
		}
		encoded := base64.StdEncoding.EncodeToString(xmlBytes)
		return BeginResult{
			RedirectURL: postLoc,
			Method:      http.MethodPost,
			FormFields: map[string]string{
				"SAMLRequest": encoded,
				"RelayState":  state,
			},
		}, nil
	}
	return BeginResult{}, errors.New("federation: saml IdP metadata has no supported SSO binding")
}

func (p *SAMLProvider) Authenticate(ctx context.Context, provider *domain.IdentityProvider, cfg domain.IdPConfig, _ string, req *http.Request, stateData StateData) (*domain.FederatedIdentity, error) {
	sp, err := p.serviceProvider(provider, cfg)
	if err != nil {
		return nil, err
	}
	assertion, err := sp.ParseResponse(req, []string{stateData.RequestID})
	if err != nil {
		return nil, err
	}
	if cfg.SAML != nil && cfg.SAML.WantAssertionsSigned && assertion.Signature == nil {
		return nil, errors.New("federation: saml assertion signature is required")
	}
	subject := ""
	if assertion.Subject != nil && assertion.Subject.NameID != nil {
		subject = assertion.Subject.NameID.Value
	}
	claims := map[string]any{"sub": subject}
	for _, statement := range assertion.AttributeStatements {
		for _, attribute := range statement.Attributes {
			values := make([]string, 0, len(attribute.Values))
			for _, value := range attribute.Values {
				values = append(values, value.Value)
			}
			if len(values) == 1 {
				claims[attribute.Name] = values[0]
			} else if len(values) > 1 {
				// 保留多值属性本身，避免 groupsClaim(claims, "groups") 截断为单个元素。
				claims[attribute.Name] = values
				claims[attribute.Name+"_list"] = values
			}
		}
	}
	if subject == "" {
		subject = claim(claims, cfg.Mapping.Subject, "nameID")
	}
	if subject == "" {
		return nil, errors.New("federation: saml assertion has no NameID")
	}
	sessionIndex := ""
	if len(assertion.AuthnStatements) > 0 {
		sessionIndex = strings.TrimSpace(assertion.AuthnStatements[0].SessionIndex)
	}
	return &domain.FederatedIdentity{
		Subject:      subject,
		SessionIndex: sessionIndex,
		Email:        claim(claims, cfg.Mapping.Email, "email", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"),
		Phone:        claim(claims, cfg.Mapping.Phone, "phone"),
		DisplayName:  claim(claims, cfg.Mapping.DisplayName, "displayName", "cn"),
		Groups:       groupsClaim(claims, cfg.Mapping.Groups), Claims: stringMap(claims),
	}, nil
}

// MetadataXML 返回 Provider 的 SP 元数据。
func (p *SAMLProvider) MetadataXML(provider *domain.IdentityProvider, cfg domain.IdPConfig) ([]byte, error) {
	sp, err := p.serviceProvider(provider, cfg)
	if err != nil {
		return nil, err
	}
	return xml.MarshalIndent(sp.Metadata(), "", "  ")
}

// SLOResult 描述处理 SAML Single Logout 后的响应动作。
type SLOResult struct {
	RedirectURL     string
	Subject         string
	SessionIndexes  []string
	UserID          string
	RevokedSessions []string
	IsRequest       bool
}

// HandleSLO 处理 IdP 发起的 SAML LogoutRequest 或回调的 LogoutResponse。
func (p *SAMLProvider) HandleSLO(provider *domain.IdentityProvider, cfg domain.IdPConfig, req *http.Request) (SLOResult, error) {
	sp, err := p.serviceProvider(provider, cfg)
	if err != nil {
		return SLOResult{}, err
	}
	if req.URL.Query().Get("SAMLResponse") != "" || req.PostFormValue("SAMLResponse") != "" {
		if req.Method == http.MethodPost {
			if err := sp.ValidateLogoutResponseForm(req.PostFormValue("SAMLResponse")); err != nil {
				return SLOResult{}, err
			}
		} else {
			if err := sp.ValidateLogoutResponseRedirect(req.URL.Query().Get("SAMLResponse")); err != nil {
				return SLOResult{}, err
			}
		}
		return SLOResult{IsRequest: false}, nil
	}
	logoutReq, err := sp.ValidateLogoutRequest(req)
	if err != nil {
		return SLOResult{}, err
	}
	subject := ""
	if logoutReq.NameID != nil {
		subject = strings.TrimSpace(logoutReq.NameID.Value)
	}
	if subject == "" {
		return SLOResult{}, errors.New("federation: saml logout request has no NameID")
	}
	sessionIndexes := make([]string, 0, len(logoutReq.AllSessionIndexes()))
	for _, index := range logoutReq.AllSessionIndexes() {
		if value := strings.TrimSpace(index.Value); value != "" {
			sessionIndexes = append(sessionIndexes, value)
		}
	}
	relayState := req.URL.Query().Get("RelayState")
	if relayState == "" {
		relayState = req.PostFormValue("RelayState")
	}
	res := SLOResult{Subject: subject, SessionIndexes: sessionIndexes, IsRequest: true}
	if sloLoc := sp.GetSLOBindingLocation(saml.HTTPRedirectBinding); sloLoc != "" {
		if u, err := sp.MakeRedirectLogoutResponse(logoutReq.ID, relayState); err == nil {
			res.RedirectURL = u.String()
		}
	}
	return res, nil
}
