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
	sdk "github.com/iam-platform/iam/packages/go/sdk"
	"golang.org/x/oauth2"
	oauthgithub "golang.org/x/oauth2/github"
)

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
		if v, ok := claims[key]; ok {
			return fmt.Sprint(v)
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
type OIDCProvider struct{ plainCallback }

func (OIDCProvider) Type() string { return "oidc" }

func (p OIDCProvider) Begin(ctx context.Context, _ *domain.IdentityProvider, cfg domain.IdPConfig, callbackURL, state string, stateData *StateData) (BeginResult, error) {
	if cfg.OIDC == nil || cfg.OIDC.Issuer == "" {
		return BeginResult{}, errors.New("federation: oidc issuer is required")
	}
	verifier := randomToken(32)
	sum := sha256.Sum256([]byte(verifier))
	stateData.CodeVerifier = verifier
	stateData.Nonce = randomToken(16)
	client, err := sdk.New(ctx, sdk.Config{
		Issuer: cfg.OIDC.Issuer, ClientID: cfg.OIDC.ClientID,
		ClientSecret: cfg.OIDC.ClientSecret, RedirectURI: callbackURL,
	})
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

func (p OIDCProvider) Authenticate(ctx context.Context, _ *domain.IdentityProvider, cfg domain.IdPConfig, callbackURL string, req *http.Request, stateData StateData) (*domain.FederatedIdentity, error) {
	code := req.URL.Query().Get("code")
	if code == "" {
		return nil, errors.New("federation: missing authorization code")
	}
	if cfg.OIDC == nil {
		return nil, errors.New("federation: oidc config missing")
	}
	client, err := sdk.New(ctx, sdk.Config{
		Issuer: cfg.OIDC.Issuer, ClientID: cfg.OIDC.ClientID,
		ClientSecret: cfg.OIDC.ClientSecret, RedirectURI: callbackURL,
	})
	if err != nil {
		return nil, err
	}
	tokens, err := client.Exchange(ctx, code, stateData.CodeVerifier, stateData.Nonce)
	if err != nil {
		return nil, err
	}
	claims, err := client.Userinfo(ctx, tokens.AccessToken, tokens.IDTokenSubject)
	if err != nil {
		return nil, err
	}
	subject := claim(claims, cfg.Mapping.Subject, "sub")
	if subject == "" {
		return nil, errors.New("federation: userinfo has no subject")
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
		if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
			return nil, err
		}
		return data, nil
	}
	profile, err := fetch("/user")
	if err != nil {
		return nil, err
	}
	subject := fmt.Sprint(profile["id"])
	if subject == "" || subject == "<nil>" {
		subject = fmt.Sprint(profile["login"])
	}
	email := fmt.Sprint(profile["email"])
	if email == "" || email == "<nil>" {
		emails, err := client.Get(strings.TrimSuffix(base, "/") + "/user/emails")
		if err == nil {
			defer emails.Body.Close()
			var list []map[string]any
			if json.NewDecoder(emails.Body).Decode(&list) == nil {
				for _, item := range list {
					if primary, ok := item["primary"].(bool); ok && primary {
						email = fmt.Sprint(item["email"])
						break
					}
				}
			}
		}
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
	u, err := url.Parse(strings.TrimSuffix(cfg.CAS.BaseURL, "/") + "/login")
	if err != nil {
		return BeginResult{}, err
	}
	q := u.Query()
	q.Set("service", callbackURL)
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
	u, err := url.Parse(strings.TrimSuffix(cfg.CAS.BaseURL, "/") + "/serviceValidate")
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("service", callbackURL)
	q.Set("ticket", ticket)
	u.RawQuery = q.Encode()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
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
		if len(values) > 0 {
			claims[key] = values[0]
		}
	}
	return &domain.FederatedIdentity{
		Subject:     result.User,
		Email:       claim(claims, cfg.Mapping.Email, "email"),
		Phone:       claim(claims, cfg.Mapping.Phone, "phone"),
		DisplayName: claim(claims, cfg.Mapping.DisplayName, "displayName"),
		Groups:      groupsClaim(claims, cfg.Mapping.Groups), Claims: stringMap(claims),
	}, nil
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
	if err := json.NewDecoder(req.Body).Decode(&in); err != nil {
		return nil, err
	}
	if in.Username == "" || in.Password == "" {
		return nil, errors.New("federation: username and password are required")
	}
	conn, err := ldap.DialURL(cfg.LDAP.URL)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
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
	search, err := conn.Search(ldap.NewSearchRequest(
		cfg.LDAP.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter, []string{"dn", "uid", "cn", "mail", "telephoneNumber", "memberOf"}, nil,
	))
	if err != nil {
		return nil, err
	}
	if len(search.Entries) != 1 {
		return nil, errors.New("federation: ldap user not found or ambiguous")
	}
	entry := search.Entries[0]
	if err := conn.Bind(entry.DN, in.Password); err != nil {
		return nil, errors.New("federation: invalid ldap credentials")
	}
	attr := func(names ...string) string {
		for _, name := range names {
			if value := entry.GetAttributeValue(name); value != "" {
				return value
			}
		}
		return ""
	}
	subject := attr("uid", "sAMAccountName", "cn")
	if subject == "" {
		subject = in.Username
	}
	claims := map[string]any{
		"sub": subject, "email": attr("mail"), "phone": attr("telephoneNumber"),
		"name": attr("cn"), "groups": entry.GetAttributeValues("memberOf"),
	}
	return &domain.FederatedIdentity{
		Subject: subject, Email: claim(claims, cfg.Mapping.Email, "email"),
		Phone:       claim(claims, cfg.Mapping.Phone, "phone"),
		DisplayName: claim(claims, cfg.Mapping.DisplayName, "name"),
		Groups:      groupsClaim(claims, cfg.Mapping.Groups), Claims: stringMap(claims),
	}, nil
}

// SAMLProvider 是 SAML 2.0 Service Provider（支持 Redirect 绑定发起与 POST ACS 响应）。
type SAMLProvider struct {
	plainCallback
	key  *rsa.PrivateKey
	cert *x509.Certificate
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

func samlBaseURL(cfg *domain.SAMLIdPConfig) string {
	if cfg != nil && cfg.BaseURL != "" {
		return strings.TrimSuffix(cfg.BaseURL, "/")
	}
	return "http://localhost:18080"
}

func (p *SAMLProvider) serviceProvider(provider *domain.IdentityProvider, cfg domain.IdPConfig, issuer string) (*saml.ServiceProvider, error) {
	if cfg.SAML == nil || cfg.SAML.MetadataXML == "" {
		return nil, errors.New("federation: saml metadata_xml is required")
	}
	metadata, err := samlsp.ParseMetadata([]byte(cfg.SAML.MetadataXML))
	if err != nil {
		return nil, err
	}
	base := strings.TrimSuffix(issuer, "/")
	metadataURL, err := url.Parse(fmt.Sprintf("%s/saml/%s/metadata", base, provider.Key))
	if err != nil {
		return nil, err
	}
	acsURL, err := url.Parse(fmt.Sprintf("%s/saml/%s/acs", base, provider.Key))
	if err != nil {
		return nil, err
	}
	sloURL, err := url.Parse(fmt.Sprintf("%s/saml/%s/slo", base, provider.Key))
	if err != nil {
		return nil, err
	}
	return &saml.ServiceProvider{
		EntityID: base + "/saml/" + provider.Key,
		Key:      p.key, Certificate: p.cert,
		MetadataURL: *metadataURL, AcsURL: *acsURL, SloURL: *sloURL,
		IDPMetadata:                metadata,
		AllowInsecureSOAPEndpoints: cfg.SAML.AllowInsecureSOAPEndpoints,
	}, nil
}

func (p *SAMLProvider) Begin(ctx context.Context, provider *domain.IdentityProvider, cfg domain.IdPConfig, _ string, state string, stateData *StateData) (BeginResult, error) {
	sp, err := p.serviceProvider(provider, cfg, samlBaseURL(cfg.SAML))
	if err != nil {
		return BeginResult{}, err
	}
	authReq, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding),
		saml.HTTPRedirectBinding, saml.HTTPPostBinding)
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

func (p *SAMLProvider) Authenticate(ctx context.Context, provider *domain.IdentityProvider, cfg domain.IdPConfig, _ string, req *http.Request, stateData StateData) (*domain.FederatedIdentity, error) {
	sp, err := p.serviceProvider(provider, cfg, samlBaseURL(cfg.SAML))
	if err != nil {
		return nil, err
	}
	assertion, err := sp.ParseResponse(req, []string{stateData.RequestID})
	if err != nil {
		return nil, err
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
			if len(values) > 0 {
				claims[attribute.Name] = values[0]
				if len(values) > 1 {
					claims[attribute.Name+"_list"] = values
				}
			}
		}
	}
	if subject == "" {
		subject = claim(claims, cfg.Mapping.Subject, "nameID")
	}
	if subject == "" {
		return nil, errors.New("federation: saml assertion has no NameID")
	}
	return &domain.FederatedIdentity{
		Subject:     subject,
		Email:       claim(claims, cfg.Mapping.Email, "email", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"),
		Phone:       claim(claims, cfg.Mapping.Phone, "phone"),
		DisplayName: claim(claims, cfg.Mapping.DisplayName, "displayName", "cn"),
		Groups:      groupsClaim(claims, cfg.Mapping.Groups), Claims: stringMap(claims),
	}, nil
}

// MetadataXML 返回 Provider 的 SP 元数据。
func (p *SAMLProvider) MetadataXML(provider *domain.IdentityProvider, cfg domain.IdPConfig) ([]byte, error) {
	sp, err := p.serviceProvider(provider, cfg, samlBaseURL(cfg.SAML))
	if err != nil {
		return nil, err
	}
	return xml.MarshalIndent(sp.Metadata(), "", "  ")
}
