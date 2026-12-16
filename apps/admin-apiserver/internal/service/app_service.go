package service

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/domain/oidcpolicy"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// AppService 管理运行时 OIDC 客户端登记。所有策略在此集中校验，避免后台
// 保存了 C1 执行链路根本不执行的配置；写操作经仓储事务递增权威版本。
type AppService struct {
	repo    repository.AppRepository
	domains VerifiedDomainReader
}

// NewAppService 接收可选的域名验证读取面：生产必须注入，未注入时任何自定义
// resource identifier 都会被拒绝，因此不存在「没配置就放行」的降级路径。
func NewAppService(repo repository.AppRepository, domains ...VerifiedDomainReader) *AppService {
	s := &AppService{repo: repo}
	if len(domains) > 0 {
		s.domains = domains[0]
	}
	return s
}

type AppPolicy struct {
	Name                             string
	ClientID                         string
	ClientType                       string
	TokenEndpointAuthMethod          string
	Status                           string
	SecretHash                       string
	RedirectURIs                     []string
	PostLogoutRedirectURIs           []string
	BackChannelLogoutURI             string
	BackChannelLogoutSessionRequired bool
	GrantTypes                       []string
	Scopes                           []string
	ResourceAudiences                []string
	AllowedOrigins                   []string
}

type AppCreateInput struct {
	Name                             string   `json:"name"`
	ClientID                         string   `json:"client_id"`
	ClientType                       string   `json:"client_type,omitempty"`
	TokenEndpointAuthMethod          string   `json:"token_endpoint_auth_method,omitempty"`
	RedirectURIs                     []string `json:"redirect_uris"`
	PostLogoutRedirectURIs           []string `json:"post_logout_redirect_uris,omitempty"`
	BackChannelLogoutURI             string   `json:"back_channel_logout_uri,omitempty"`
	BackChannelLogoutSessionRequired bool     `json:"back_channel_logout_session_required,omitempty"`
	GrantTypes                       []string `json:"grant_types,omitempty"`
	Scopes                           []string `json:"scopes,omitempty"`
	ResourceAudiences                []string `json:"resource_audiences,omitempty"`
	AllowedOrigins                   []string `json:"allowed_origins,omitempty"`
	Status                           string   `json:"status,omitempty"`
}

type AppUpdateInput struct {
	Name                             string   `json:"name,omitempty"`
	ClientType                       string   `json:"client_type,omitempty"`
	TokenEndpointAuthMethod          string   `json:"token_endpoint_auth_method,omitempty"`
	Status                           string   `json:"status,omitempty"`
	RedirectURIs                     []string `json:"redirect_uris,omitempty"`
	PostLogoutRedirectURIs           []string `json:"post_logout_redirect_uris,omitempty"`
	BackChannelLogoutURI             *string  `json:"back_channel_logout_uri,omitempty"`
	BackChannelLogoutSessionRequired *bool    `json:"back_channel_logout_session_required,omitempty"`
	GrantTypes                       []string `json:"grant_types,omitempty"`
	Scopes                           []string `json:"scopes,omitempty"`
	ResourceAudiences                []string `json:"resource_audiences,omitempty"`
	AllowedOrigins                   []string `json:"allowed_origins,omitempty"`
}

var (
	clientIDRe = regexp.MustCompile(`^[A-Za-z0-9._~-]{3,128}$`)
	// 应用注册权限只能登记业务资源；管理 API audience 由租户/平台权限另行维护。
	allowedResources = map[string]bool{"iam-userinfo": true}
	allowedScopes    = map[string]bool{"openid": true, "profile": true, "email": true, "phone": true}
	allowedGrants    = map[string]bool{"authorization_code": true, "refresh_token": true, "client_credentials": true}
)

// IsServiceAccount 判断策略是否登记了 client_credentials grant。
func IsServiceAccount(grantTypes []string) bool {
	return containsString(grantTypes, "client_credentials")
}

// serviceAccountSubject 为机器 app 生成不与用户 ID 重叠的 svc_ subject。
func serviceAccountSubject(isService bool) string {
	if !isService {
		return ""
	}
	return newID("svc")
}

// resolveServiceAccountID 在保存策略时决定机器 subject 的归属：
//   - 退出 client_credentials：清空，旧 svc_ subject 立即失效；
//   - 保持 client_credentials 且已有 subject：沿用，避免普通字段编辑
//     （name/scopes/status）把已有 RBAC 绑定全部变成孤儿；
//   - 新进入 client_credentials：生成新的 svc_ subject。
func resolveServiceAccountID(existing string, grantTypes []string) string {
	if !IsServiceAccount(grantTypes) {
		return ""
	}
	if existing != "" {
		return existing
	}
	return serviceAccountSubject(true)
}

func invalidApp(message string) error {
	return response.NewAPIError(response.CodeValidation, message, nil)
}

func checkRedirects(kind oidcpolicy.Kind, label string, values []string) error {
	for _, value := range values {
		if !oidcpolicy.ValidRedirect(kind, value) {
			return invalidApp(label + " must be an exact https or loopback URI without wildcard or fragment")
		}
	}
	return nil
}

func checkList(label string, values []string, allowed map[string]bool) error {
	for _, value := range values {
		if !allowed[value] {
			return invalidApp(label + " is not registered: " + value)
		}
	}
	return nil
}

// validateAppResourceAudiences 决定一个 audience 能否登记到应用上。
// iam-userinfo 是默认内部 audience；iam-* 保留字必须平台授权；业务 URI
// 必须落在应用已验证域名的 host 下，路径可不同。
func validateAppResourceAudiences(ctx context.Context, tenantID, appID string, values []string, domains VerifiedDomainReader) error {
	for _, resource := range values {
		if allowedResources[resource] {
			continue
		}
		lower := strings.ToLower(resource)
		if lower == "iam-admin" || strings.HasPrefix(lower, "iam-") || strings.Contains(lower, "admin") {
			return response.NewAPIError(response.CodeForbidden, "management audience requires separate authorization: "+resource, nil)
		}
		u, err := url.Parse(resource)
		if err != nil || !u.IsAbs() || u.Scheme != "https" || u.Fragment != "" || u.RawQuery != "" ||
			u.User != nil || u.Opaque != "" || u.Host == "" {
			return invalidApp("resource must be an absolute https URI without query or fragment: " + resource)
		}
		host := strings.ToLower(u.Hostname())
		if host == "" || net.ParseIP(host) != nil || strings.Contains(u.Host, "@") {
			return invalidApp("resource host must be a verified public hostname")
		}
		if domains == nil {
			return invalidApp("domain verification is not configured")
		}
		ok, err := domains.HasUsableHost(ctx, appID, host)
		if err != nil {
			return response.NewAPIError(response.CodeStateUnavailable, "domain verification state unavailable", nil)
		}
		if !ok {
			return invalidApp("resource host is not verified: " + host)
		}
	}
	return nil
}

type boundDomainReader struct {
	ctx    context.Context
	appID  string
	reader VerifiedDomainReader
}

func (r boundDomainReader) HasUsableHost(_ context.Context, _, host string) (bool, error) {
	if r.reader == nil {
		return false, nil
	}
	return r.reader.HasUsableHost(r.ctx, r.appID, host)
}

func containsString(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}

// ValidateAppPolicy 返回可以直接落库的策略与一次性明文 secret（public 为空）。
func ValidateAppPolicy(in AppCreateInput, domains ...VerifiedDomainReader) (AppPolicy, error) {
	var out AppPolicy
	in.Name = strings.TrimSpace(in.Name)
	in.ClientID = strings.TrimSpace(in.ClientID)
	if in.Name == "" || !clientIDRe.MatchString(in.ClientID) {
		return out, invalidApp("name and client_id are required")
	}
	out.Name, out.ClientID = in.Name, in.ClientID

	out.ClientType = in.ClientType
	if out.ClientType == "" {
		out.ClientType = "public"
	}
	if out.ClientType != "public" && out.ClientType != "confidential" {
		return out, invalidApp("client_type must be public or confidential")
	}
	out.TokenEndpointAuthMethod = in.TokenEndpointAuthMethod
	if out.TokenEndpointAuthMethod == "" {
		if out.ClientType == "confidential" {
			out.TokenEndpointAuthMethod = "client_secret_basic"
		} else {
			out.TokenEndpointAuthMethod = "none"
		}
	}
	if out.ClientType == "public" && out.TokenEndpointAuthMethod != "none" ||
		out.ClientType == "confidential" && out.TokenEndpointAuthMethod != "client_secret_basic" {
		return out, invalidApp("client_type and token_endpoint_auth_method do not match")
	}

	serviceAccount := IsServiceAccount(in.GrantTypes)
	out.RedirectURIs = append([]string(nil), in.RedirectURIs...)
	if !serviceAccount && len(out.RedirectURIs) == 0 {
		return out, invalidApp("at least one redirect_uri is required")
	}
	if err := checkRedirects(oidcpolicy.Redirect, "redirect_uri", out.RedirectURIs); err != nil {
		return out, err
	}
	out.PostLogoutRedirectURIs = append([]string(nil), in.PostLogoutRedirectURIs...)
	if err := checkRedirects(oidcpolicy.PostLogout, "post_logout_redirect_uri", out.PostLogoutRedirectURIs); err != nil {
		return out, err
	}
	out.BackChannelLogoutURI = strings.TrimSpace(in.BackChannelLogoutURI)
	if len(out.BackChannelLogoutURI) > 2048 || (out.BackChannelLogoutURI != "" && !oidcpolicy.ValidRedirect(oidcpolicy.BackChannel, out.BackChannelLogoutURI)) {
		return out, invalidApp("back_channel_logout_uri must be an exact https URI on a public host without wildcard or fragment")
	}
	out.BackChannelLogoutSessionRequired = in.BackChannelLogoutSessionRequired

	out.GrantTypes = append([]string(nil), in.GrantTypes...)
	if len(out.GrantTypes) == 0 {
		out.GrantTypes = []string{"authorization_code", "refresh_token"}
	}
	if err := checkList("grant_type", out.GrantTypes, allowedGrants); err != nil {
		return out, err
	}
	// client_credentials 与授权码族互斥：机器没有用户会话，不能混签 refresh token。
	if IsServiceAccount(out.GrantTypes) {
		if out.ClientType != "confidential" || out.TokenEndpointAuthMethod != "client_secret_basic" {
			return out, invalidApp("client_credentials requires a confidential client with client_secret_basic")
		}
		if len(out.GrantTypes) != 1 {
			return out, invalidApp("client_credentials cannot be combined with other grants")
		}
	} else if !containsString(out.GrantTypes, "authorization_code") {
		return out, invalidApp("authorization_code grant is required")
	}

	out.Scopes = append([]string(nil), in.Scopes...)
	if len(out.Scopes) == 0 {
		out.Scopes = []string{"openid", "profile"}
	}
	if serviceAccount {
		// 机器 scope 是资源端权限标识（如 billing.read），不是 OIDC 登录 scope；
		// 仍禁止 admin 保留词，避免通过 app 注册获得管理面权限。
		for _, scope := range out.Scopes {
			if strings.Contains(strings.ToLower(scope), "admin") {
				return out, invalidApp("management scope requires separate authorization: " + scope)
			}
		}
	} else if err := checkList("scope", out.Scopes, allowedScopes); err != nil {
		return out, err
	}

	out.ResourceAudiences = append([]string(nil), in.ResourceAudiences...)
	if len(out.ResourceAudiences) == 0 {
		out.ResourceAudiences = []string{"iam-userinfo"}
	}
	var domainReader VerifiedDomainReader
	if len(domains) > 0 {
		domainReader = domains[0]
	}
	if err := validateAppResourceAudiences(context.Background(), "", "", out.ResourceAudiences, domainReader); err != nil {
		return out, err
	}

	out.AllowedOrigins = append([]string(nil), in.AllowedOrigins...)
	out.Status = in.Status
	if out.Status == "" {
		out.Status = "active"
	}
	if out.Status != "active" && out.Status != "disabled" {
		return out, invalidApp("status must be active or disabled")
	}

	// 明文 secret 只在 Create/RotateSecret 中生成；策略校验函数保持纯校验，
	// 不提前制造永远不会交付给调用方的凭据。
	return out, nil
}

// Create 返回一次性明文 secret（仅 confidential），之后只能轮换、不能读回。
func (s *AppService) Create(ctx context.Context, in AppCreateInput) (string, *domain.App, error) {
	// 创建时还没有 appID，因此自定义 audience 无法证明域名归属；先创建应用，
	// 完成域名验证后再通过 Update 登记业务 resource identifier。
	// 这里必须直接返回 400，不能带着空 appID 与无租户上下文去查域名状态，
	// 否则仓储会以 ErrTenantContextMissing 失败并退化成 503。
	for _, resource := range in.ResourceAudiences {
		if !allowedResources[resource] {
			return "", nil, invalidApp("resource_audiences requires a verified domain and can only be added after app creation: " + resource)
		}
	}
	policy, err := ValidateAppPolicy(in, s.domains)
	if err != nil {
		return "", nil, err
	}
	if s.repo == nil {
		return "", nil, errors.New("app repository is not configured")
	}
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return "", nil, err
	}
	secret := ""
	if policy.ClientType == "confidential" {
		secret = in.ClientID + "." + NewSecretToken(24)
		hash, err := passwordhash.Default().Hash(secret)
		if err != nil {
			return "", nil, err
		}
		policy.SecretHash = hash
	}
	now := time.Now().UTC()
	app := &domain.App{
		ID:                               newID("app"),
		TenantID:                         tenantID,
		ServiceAccountID:                 resolveServiceAccountID("", policy.GrantTypes),
		ClientID:                         policy.ClientID,
		Name:                             policy.Name,
		ClientType:                       policy.ClientType,
		TokenEndpointAuthMethod:          policy.TokenEndpointAuthMethod,
		SecretHash:                       policy.SecretHash,
		Status:                           policy.Status,
		BackChannelLogoutURI:             policy.BackChannelLogoutURI,
		BackChannelLogoutSessionRequired: policy.BackChannelLogoutSessionRequired,
		CreatedAt:                        now,
		UpdatedAt:                        now,
	}
	if app.RedirectURIs, err = marshalList(policy.RedirectURIs); err != nil {
		return "", nil, err
	}
	if app.PostLogoutRedirectURIs, err = marshalList(policy.PostLogoutRedirectURIs); err != nil {
		return "", nil, err
	}
	if app.GrantTypes, err = marshalList(policy.GrantTypes); err != nil {
		return "", nil, err
	}
	if app.Scopes, err = marshalList(policy.Scopes); err != nil {
		return "", nil, err
	}
	if app.ResourceAudiences, err = marshalList(policy.ResourceAudiences); err != nil {
		return "", nil, err
	}
	if app.AllowedOrigins, err = marshalList(policy.AllowedOrigins); err != nil {
		return "", nil, err
	}
	if err := s.repo.Create(ctx, app); err != nil {
		if errors.Is(err, repository.ErrDuplicateCode) {
			return "", nil, response.NewAPIError(response.CodeConflict, "client_id already exists", nil)
		}
		return "", nil, err
	}
	return secret, app, nil
}

func marshalList(values []string) (string, error) {
	if values == nil {
		values = []string{}
	}
	data, err := json.Marshal(values)
	return string(data), err
}

func unmarshalList(raw string) ([]string, error) {
	var values []string
	if raw == "" {
		return []string{}, nil
	}
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return nil, err
	}
	return values, nil
}

func (s *AppService) List(ctx context.Context) ([]domain.App, error) {
	return s.repo.List(ctx)
}

func (s *AppService) Get(ctx context.Context, id string) (*domain.App, error) {
	app, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return nil, mapNotFound(err, "app not found")
	}
	return app, nil
}

// 内置客户端由部署/种子登记，是控制台与托管页的自举依赖。管理端不能
// 删除或停用它们；启用（status=active）与其他策略字段仍可提交。
func CheckBuiltinDelete(app *domain.App) error {
	if app != nil && app.Builtin {
		return response.NewAPIError(response.CodeValidation, "builtin apps cannot be deleted", nil)
	}
	return nil
}

// CheckBuiltinStatus 只拒绝把内置客户端改成非 active；空表示本次不改状态。
func CheckBuiltinStatus(app *domain.App, status string) error {
	if app != nil && app.Builtin && status != "" && status != "active" {
		return response.NewAPIError(response.CodeValidation, "builtin apps cannot be disabled", nil)
	}
	return nil
}

// Update 只改显式提交的字段；任何策略变更都走同一校验，再整体写回。
func (s *AppService) Update(ctx context.Context, id string, in AppUpdateInput) (*domain.App, error) {
	app, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return nil, mapNotFound(err, "app not found")
	}
	if err := CheckBuiltinStatus(app, in.Status); err != nil {
		return nil, err
	}
	policy, err := ValidateAppPolicy(AppCreateInput{
		Name:                             firstOf(in.Name, app.Name),
		ClientID:                         app.ClientID,
		ClientType:                       firstOf(in.ClientType, app.ClientType),
		TokenEndpointAuthMethod:          firstOf(in.TokenEndpointAuthMethod, app.TokenEndpointAuthMethod),
		Status:                           firstOf(in.Status, app.Status),
		RedirectURIs:                     orList(in.RedirectURIs, app.RedirectURIs),
		PostLogoutRedirectURIs:           orList(in.PostLogoutRedirectURIs, app.PostLogoutRedirectURIs),
		BackChannelLogoutURI:             optionalString(in.BackChannelLogoutURI, app.BackChannelLogoutURI),
		BackChannelLogoutSessionRequired: optionalBool(in.BackChannelLogoutSessionRequired, app.BackChannelLogoutSessionRequired),
		GrantTypes:                       orList(in.GrantTypes, app.GrantTypes),
		Scopes:                           orList(in.Scopes, app.Scopes),
		ResourceAudiences:                orList(in.ResourceAudiences, app.ResourceAudiences),
		AllowedOrigins:                   orList(in.AllowedOrigins, app.AllowedOrigins),
	}, boundDomainReader{ctx: ctx, appID: app.ID, reader: s.domains})
	if err != nil {
		return nil, err
	}
	// 类型切换必须轮换凭据：public 不能继承 confidential 的 secret。
	if policy.ClientType == "public" {
		policy.SecretHash = ""
	} else if app.ClientType == "public" {
		secret := app.ClientID + "." + NewSecretToken(24)
		hash, err := passwordhash.Default().Hash(secret)
		if err != nil {
			return nil, err
		}
		policy.SecretHash = hash
	} else {
		policy.SecretHash = app.SecretHash
	}
	app.Name, app.ClientType, app.TokenEndpointAuthMethod = policy.Name, policy.ClientType, policy.TokenEndpointAuthMethod
	app.Status, app.SecretHash, app.UpdatedAt = policy.Status, policy.SecretHash, time.Now().UTC()
	// 机器身份随 grant 切换生成或清空；保持机器身份时沿用既有 svc_ subject，
	// 否则每次改 name/scopes/status 都会让已有 RBAC 绑定变成孤儿。
	app.ServiceAccountID = resolveServiceAccountID(app.ServiceAccountID, policy.GrantTypes)
	app.BackChannelLogoutURI = policy.BackChannelLogoutURI
	app.BackChannelLogoutSessionRequired = policy.BackChannelLogoutSessionRequired
	if app.RedirectURIs, err = marshalList(policy.RedirectURIs); err != nil {
		return nil, err
	}
	if app.PostLogoutRedirectURIs, err = marshalList(policy.PostLogoutRedirectURIs); err != nil {
		return nil, err
	}
	if app.GrantTypes, err = marshalList(policy.GrantTypes); err != nil {
		return nil, err
	}
	if app.Scopes, err = marshalList(policy.Scopes); err != nil {
		return nil, err
	}
	if app.ResourceAudiences, err = marshalList(policy.ResourceAudiences); err != nil {
		return nil, err
	}
	if app.AllowedOrigins, err = marshalList(policy.AllowedOrigins); err != nil {
		return nil, err
	}
	if err := s.repo.Update(ctx, app); err != nil {
		return nil, err
	}
	return app, nil
}

func (s *AppService) Delete(ctx context.Context, id string) error {
	if s.repo == nil {
		return errors.New("app repository is not configured")
	}
	app, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return mapNotFound(err, "app not found")
	}
	if err := CheckBuiltinDelete(app); err != nil {
		return err
	}
	return mapNotFound(s.repo.Delete(ctx, id), "app not found")
}

// RotateSecret 返回新的明文 secret；public 客户端没有 secret，显式拒绝。
func (s *AppService) RotateSecret(ctx context.Context, id string) (string, error) {
	app, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return "", mapNotFound(err, "app not found")
	}
	if app.ClientType != "confidential" {
		return "", invalidApp("public client has no secret to rotate")
	}
	secret := app.ClientID + "." + NewSecretToken(24)
	hash, err := passwordhash.Default().Hash(secret)
	if err != nil {
		return "", err
	}
	app.SecretHash = hash
	app.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, app); err != nil {
		return "", err
	}
	return secret, nil
}

func firstOf(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// nil 指针表示本次未提交该字段；显式空串/false 表示清空或关闭。
func optionalString(in *string, fallback string) string {
	if in == nil {
		return fallback
	}
	return strings.TrimSpace(*in)
}

func optionalBool(in *bool, fallback bool) bool {
	if in == nil {
		return fallback
	}
	return *in
}

// nil 表示本次未提交该字段；显式空数组表示清空（重定向等必填集合会被校验拒绝）。
func orList(in []string, fallback string) []string {
	if in != nil {
		return in
	}
	values, err := unmarshalList(fallback)
	if err != nil {
		return []string{}
	}
	return values
}
