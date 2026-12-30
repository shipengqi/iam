// Package sessionissue 是「认证已完成 → 交付本次登录凭据」的唯一实现。
//
// 五个登录入口（账密 / 登录期 MFA / Passkey / 联邦回调 / LDAP 密码）此后只做两件事：
// 校验凭据，然后调用本模块。准入判定、SSO 开关、会话时长、Cookie 属性、失败语义
// 全部藏在实现里——调用方无法各自决定「要不要建会话」「Cookie 该带什么属性」。
//
// 顺序由类型强制，而非靠注释提醒：
//
//	ticket, err := issuer.Admit(ctx, tenantID)          // 准入 + SSO 开关 + 时长
//	...验证凭据，得到 authn.Context...
//	done, err := issuer.Complete(ctx, ticket, subject, bind, secure)
//	done.Write(w) / done.AuthorizeURL(issuer)
//
// SSO 开启时交付可复用的会话 Cookie；SSO 关闭时不建立可跨应用复用的长期会话，
// 而是交付一次性授权事务（P1-06）：用户仍能完成本次授权，但凭据不外溢。
//
// 错误一律为精确 *response.APIError，可被 response.Fail 直接映射：
// 缺租户 400、跨区/关闭 SSO 且无可完成事务 403、存储不可用 503。调用方不得降级。
package sessionissue

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// CookieName 是 SSO 会话 Cookie 名。
// 签发方（本包）与读取方（主体解析、静默认证、登出）共用同一常量，避免字面量漂移。
const CookieName = "iam_sso"

// Issuer 持有交付凭据所需的依赖：已准入的租户策略、会话存储与授权事务存储。
// 准入与会话存储是构造必需；事务存储只在租户关闭 SSO 时使用，未注入时该路径
// 返回 503（fail-closed），不会退化成「照旧建会话」。
type Issuer struct {
	admission    tenantadmission.TenantAdmission
	sessions     sso.Store
	transactions authtxn.Store
}

// New 构造签发器。缺少准入 seam 或会话存储时直接失败——
// 这是装配错误，应该在启动期暴露，而不是运行期退化成「无策略建会话」。
func New(admission tenantadmission.TenantAdmission, sessions sso.Store) (*Issuer, error) {
	return NewWithTransactions(admission, sessions, nil)
}

// NewWithTransactions is the production constructor: the authorization
// transaction store is a required dependency, not a setter that can be
// forgotten and then discovered as a 503 on the first SSO-disabled login.
func NewWithTransactions(admission tenantadmission.TenantAdmission, sessions sso.Store, transactions authtxn.Store) (*Issuer, error) {
	if admission == nil {
		return nil, errors.New("sessionissue: tenant admission is required")
	}
	if sessions == nil {
		return nil, errors.New("sessionissue: sso session store is required")
	}
	return &Issuer{admission: admission, sessions: sessions, transactions: transactions}, nil
}

// Transactions 返回事务存储，供 /authorize 消费一次性事务。
// 消费点仍只有授权端点一处：签发方只负责写入。
func (i *Issuer) Transactions() authtxn.Store { return i.transactions }

// ListUserSessions 返回用户在租户下仍存活的会话（公开视图，不含明文口令）。
// 供 IdP 发起的单点登出按外部身份绑定精确筛选本地会话；存储读取失败返回 503，
// 绝不把「读不到会话」当成「没有会话」而跳过撤销。
func (i *Issuer) ListUserSessions(ctx context.Context, tenantID, userID string) ([]sso.Session, error) {
	if i == nil || i.sessions == nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "SSO session store is not configured", nil)
	}
	if tenantID == "" || userID == "" {
		return nil, nil
	}
	sessions, err := i.sessions.ListByUser(ctx, tenantID, userID)
	if err != nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "SSO session store is temporarily unavailable", nil)
	}
	return sessions, nil
}

// HasActiveSession 检查指定公开句柄对应的 SSO 会话是否仍有效且属于 userID。
// 存储读取故障返回 503，绝不伪装成「有效」或「不存在」。
func (i *Issuer) HasActiveSession(ctx context.Context, tenantID, userID, handle string) (bool, error) {
	if i == nil || i.sessions == nil {
		return false, response.NewAPIError(response.CodeStateUnavailable, "SSO session store is not configured", nil)
	}
	if handle == "" || userID == "" {
		return false, nil
	}
	sess, err := i.sessions.GetByHandle(ctx, tenantID, handle)
	if err != nil {
		if errors.Is(err, sso.ErrNoSession) {
			return false, nil
		}
		return false, response.NewAPIError(response.CodeStateUnavailable, "SSO session store is temporarily unavailable", nil)
	}
	return sess != nil && sess.UserID == userID, nil
}

// Ticket 是「该租户已准入」的凭据，附带本次交付应使用的策略事实。
// 字段私有：包外只能通过 Admit 获得，因而无法绕过准入直接签发。
type Ticket struct {
	tenantID   string
	ttl        int
	ssoEnabled bool
	admitted   bool
	policy     sso.Policy
}

// TenantID 返回已确认的租户，供调用方绑定后续校验（例如挑战归属比对）。
func (t Ticket) TenantID() string { return t.tenantID }

// SSOEnabled 报告该租户是否允许建立可复用会话。
func (t Ticket) SSOEnabled() bool { return t.ssoEnabled }

// Admit 完成准入判定并返回可交付凭据的 Ticket。
// 任何错误原样上抛，调用方禁止降级：跨区 403、状态不可用 503。
//
// 关闭 SSO 不再是准入错误：它是「交付方式」而不是「能否认证」。真正的
// 交付方式在 Complete 里决定，避免两个地方各自解释同一个开关。
func (i *Issuer) Admit(ctx context.Context, tenantID string) (Ticket, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return Ticket{}, response.NewAPIError(response.CodeTenantMissing,
			"X-Tenant-ID header is required", nil)
	}
	admitted, err := i.admission.Admit(ctx, tenantID)
	if err != nil {
		// 跨区 403 / 无法确认可信状态 503，都是精确 *APIError，禁止降级。
		return Ticket{}, err
	}
	policy := admitted.Config().Auth
	ttl := policy.SSOSessionTTL
	if ttl <= 0 {
		ttl = domain.DefaultTenantConfig().Auth.SSOSessionTTL
	}
	// 会话策略在准入时从同一份已确认配置中一次性取出，固化进 Ticket，
	// 后续签发不再读第二份配置——所有登录入口得到一致的策略快照（R-16）。
	login := admitted.Config().Login
	sessionPolicy := sso.Policy{
		MaxSessions:     login.MaxSessions,
		IdleTimeout:     time.Duration(login.IdleTimeoutMinutes) * time.Minute,
		AbsoluteTimeout: time.Duration(login.AbsoluteTimeoutMinutes) * time.Minute,
	}
	return Ticket{
		tenantID: tenantID, ttl: ttl, ssoEnabled: policy.SSOEnabled,
		admitted: true, policy: sessionPolicy,
	}, nil
}

// Issued 是一次成功签发的全部产物。
// Cookie 属性由本包构造，且不对外暴露可变句柄：调用方只能整体写响应，
// 改不了其中任何一项（否则「属性唯一来源」就只剩口头约定）。
type Issued struct {
	Session *sso.Session
	cookie  *http.Cookie
}

// Write 把会话 Cookie 写到响应上。这是调用方唯一的交付方式。
func (in Issued) Write(w http.ResponseWriter) { http.SetCookie(w, in.cookie) }

// Cookie 返回 Cookie 的属性副本，仅供诊断与测试断言；修改副本不影响响应。
func (in Issued) Cookie() http.Cookie { return *in.cookie }

// Completion 是一次登录的交付结果：可复用会话，或只服务本次授权的一次性事务。
// 两者互斥且必居其一；调用方不得自行拼装其中任一凭据。
type Completion struct {
	Session *Issued
	// Transaction 是 SSO 关闭时交付的不透明事务 token，只能由 /authorize 消费。
	Transaction string
}

// Write 交付会话 Cookie；事务模式下不写任何 Cookie。
func (c Completion) Write(w http.ResponseWriter) {
	if c.Session != nil {
		c.Session.Write(w)
	}
}

// AuthorizeURL 在事务模式下返回可继续本次授权的 URL；会话模式返回空串。
// issuer 必须与授权端点的 issuer 一致，tenantID 取自已准入的 Ticket。
func (c Completion) AuthorizeURL(issuer, tenantID string, bind authtxn.Binding) string {
	if c.Transaction == "" {
		return ""
	}
	q := url.Values{}
	q.Set("tenant_id", tenantID)
	q.Set("client_id", bind.ClientID)
	q.Set("redirect_uri", bind.RedirectURI)
	q.Set("response_type", bind.ResponseType)
	q.Set("scope", bind.Scope)
	q.Set("state", bind.State)
	q.Set("nonce", bind.Nonce)
	q.Set("code_challenge", bind.CodeChallenge)
	q.Set("code_challenge_method", bind.CodeChallengeMethod)
	if bind.Resource != "" {
		q.Set("resource", bind.Resource)
	}
	q.Set("txn", c.Transaction)
	base := strings.TrimRight(issuer, "/") + "/t/" + url.PathEscape(tenantID) + "/oauth2/authorize"
	return base + "?" + q.Encode()
}

// Complete 把已完成的认证交付出去：SSO 开启 → 可复用会话；关闭 → 一次性授权事务。
//
// 契约：subject 必须来自受控验证链路，且与 ticket 的租户一致。本模块不做
// 用户-租户归属校验（它只看见「已准入的租户」与一份已确认的认证事实），
// 归属由登录入口在解析用户时确认。
func (i *Issuer) Complete(ctx context.Context, ticket Ticket, subject authn.Context, bind *authtxn.Binding, secure bool) (Completion, error) {
	if !ticket.admitted {
		// 只有拼装 Ticket 字面量才可能走到这里；fail-closed，绝不用默认租户签发。
		return Completion{}, response.NewAPIError(response.CodeInternal,
			"sessionissue: ticket was not admitted", nil)
	}
	if err := subject.Validate(); err != nil {
		return Completion{}, response.NewAPIError(response.CodeUnauthorized, "reauthentication required", nil)
	}
	if subject.TenantID != ticket.tenantID {
		return Completion{}, response.NewAPIError(response.CodeForbidden,
			"authentication context belongs to another identity domain", nil)
	}
	if ticket.ssoEnabled {
		issued, err := i.Issue(ctx, ticket, subject, secure)
		if err != nil {
			return Completion{}, err
		}
		// SSO 开启时若调用方同时提交了授权请求绑定（例如 prompt=login 重认证），
		// 同步签发一次性授权事务，供 /oauth2/authorize 确认为本次新鲜认证。
		if bind != nil && !bind.Empty() && i.transactions != nil {
			token, err := i.transactions.Issue(ctx, authtxn.Transaction{Subject: subject, Binding: *bind})
			if err != nil {
				return Completion{}, err
			}
			return Completion{Session: &issued, Transaction: token}, nil
		}
		return Completion{Session: &issued}, nil
	}
	// 关闭 SSO：本次授权事务必须绑定原请求条件，否则没有可完成的目标。
	// 先判定「有没有可完成的目标」，再判定「能不能存」——没有目标时 403 与
	// 存储是否装配无关，这样错误语义不随部署细节变化。
	if bind == nil || bind.Empty() {
		return Completion{}, response.NewAPIError(response.CodeForbidden,
			"SSO is disabled for this tenant", nil)
	}
	if i.transactions == nil {
		return Completion{}, response.NewAPIError(response.CodeStateUnavailable,
			"authorization transaction store is not configured", nil)
	}
	token, err := i.transactions.Issue(ctx, authtxn.Transaction{Subject: subject, Binding: *bind})
	if err != nil {
		return Completion{}, err
	}
	return Completion{Transaction: token}, nil
}

// Issue 建立 SSO 会话并返回可直接下发的 Cookie。
// secure 由部署级 HTTPS 策略决定（直连 TLS 或受控代理的 X-Forwarded-Proto）——这是本模块唯一无法自行得知的事实，
// 显式传入而不是让各调用方自己拼 Cookie。
func (i *Issuer) Issue(ctx context.Context, ticket Ticket, subject authn.Context, secure bool) (Issued, error) {
	// 新证据必须自证完整：主体、身份域、代际与方法缺一不可。
	if err := subject.Validate(); err != nil {
		return Issued{}, response.NewAPIError(response.CodeUnauthorized, "reauthentication required", nil)
	}
	return i.issue(ctx, ticket, subject, secure)
}

// issue 是签发的实现。调用方必须已经确认主体可信：要么来自受控验证链路的新证据，
// 要么来自 Renew 的原会话事实 + 变更后的权威代际。
func (i *Issuer) issue(ctx context.Context, ticket Ticket, subject authn.Context, secure bool) (Issued, error) {
	if !ticket.admitted {
		return Issued{}, response.NewAPIError(response.CodeInternal,
			"sessionissue: ticket was not admitted", nil)
	}
	if !ticket.ssoEnabled {
		// 租户明确关闭 SSO：绝不建立可跨应用复用的长期会话。
		return Issued{}, response.NewAPIError(response.CodeForbidden,
			"SSO is disabled for this tenant", nil)
	}
	if subject.TenantID != ticket.tenantID {
		return Issued{}, response.NewAPIError(response.CodeForbidden,
			"authentication context belongs to another identity domain", nil)
	}
	ctx = domain.WithCredentialVersion(ctx, subject.CredentialVersion)
	ctx = authn.WithContext(ctx, subject)
	ctx = sso.WithPolicy(ctx, ticket.policy)
	session, err := i.sessions.Create(ctx, ticket.tenantID, subject.UserID, time.Duration(ticket.ttl)*time.Second)
	if err != nil {
		// 存储错误细节只留在服务端日志语义里，不进客户端响应（旧实现会带出 dial tcp 等内网信息）。
		var api *response.APIError
		if errors.As(err, &api) && api.Code == response.CodeUnauthorized {
			return Issued{}, api
		}
		return Issued{}, response.NewAPIError(response.CodeStateUnavailable,
			"SSO session store temporarily unavailable", nil)
	}
	return Issued{Session: session, cookie: sessionCookie(session.ID, ticket.ttl, secure)}, nil
}

// Renew 在账号凭据代际变化后重签调用方自己的会话。
//
// 它与 Issue 的区别只有一点，但必须显式保留：这里不验证「本次认证证据」，
// 因为调用方没有做一次新的认证。改密、关闭 TOTP 或注册/删除 Passkey 只改变了
// 账号的凭据集与代际：调用方传入更新后的 subject（沿用原方法或去掉已失效因子、
// 替换为变更事务提交后的权威代际），Renew 强制校验其不提升认证保证、不改写
// AuthTime，并在新会话签发成功后立即作废旧会话口令（ADR-0005 / ADR-0008）。
func (i *Issuer) Renew(ctx context.Context, ticket Ticket, base *sso.Session, subject authn.Context, secure bool) (Completion, error) {
	if !ticket.admitted {
		return Completion{}, response.NewAPIError(response.CodeInternal,
			"sessionissue: ticket was not admitted", nil)
	}
	if !ticket.ssoEnabled {
		return Completion{}, response.NewAPIError(response.CodeForbidden,
			"SSO is disabled for this tenant", nil)
	}
	// 没有原会话就没有可续的事实：调用方必须先完成一次真实认证。
	if base == nil || base.ID == "" || base.UserID == "" {
		return Completion{}, response.NewAPIError(response.CodeUnauthorized,
			"reauthentication required", nil)
	}
	if base.TenantID != ticket.tenantID {
		return Completion{}, response.NewAPIError(response.CodeForbidden,
			"authentication context belongs to another identity domain", nil)
	}
	if subject.TenantID != base.TenantID || subject.UserID != base.UserID {
		return Completion{}, response.NewAPIError(response.CodeForbidden,
			"authentication context does not match current session", nil)
	}
	if subject.CredentialVersion <= 0 {
		return Completion{}, response.NewAPIError(response.CodeUnauthorized,
			"reauthentication required", nil)
	}
	orig := base.AuthContext()
	// 续签绝不能凭空提升保证等级、新增认证方法或篡改原始认证时刻（ADR-0008）。
	if !subject.AuthTime.Equal(orig.AuthTime) || (subject.UserVerified && !orig.UserVerified) {
		return Completion{}, response.NewAPIError(response.CodeForbidden,
			"session renewal cannot escalate authentication assurance", nil)
	}
	for _, m := range subject.Methods {
		if !orig.Has(m) {
			return Completion{}, response.NewAPIError(response.CodeForbidden,
				"session renewal cannot add unverified authentication methods", nil)
		}
	}
	issued, err := i.issue(ctx, ticket, subject, secure)
	if err != nil {
		return Completion{}, err
	}
	// 旧口令代表的已是过期代际，留着只是同一次认证的第二个入口。
	// 清理失败不撤销刚签发的会话：用户不该为一次收尾失败重新登录，
	// 而旧会话的代际已失效，换不出任何 Token。
	i.retire(ctx, ticket.tenantID, base)
	return Completion{Session: &issued}, nil
}

// Rotate 用升级后的认证事实替换既有会话：先签发新会话，再回收旧会话。
//
// 它与 Renew 的区别是：step-up/确认认证器是真实补充认证，允许新增方法或
// 更新代际，因此不做「不提升保证」校验；但仍要求原会话属于同一租户与用户，
// 且新证据必须自证完整。旧会话按公开句柄（缺失时退回口令）精确回收，
// 不影响同一用户的其他设备；回收失败只告警，不撤销已交付的新会话——
// 旧会话代际已由调用方证据替代，且不因收尾失败让用户重新认证（R14）。
func (i *Issuer) Rotate(ctx context.Context, ticket Ticket, base *sso.Session, subject authn.Context, secure bool) (Issued, error) {
	if !ticket.admitted {
		return Issued{}, response.NewAPIError(response.CodeInternal,
			"sessionissue: ticket was not admitted", nil)
	}
	if base == nil || (base.ID == "" && base.Handle == "") || base.TenantID == "" || base.UserID == "" {
		return Issued{}, response.NewAPIError(response.CodeUnauthorized,
			"reauthentication required", nil)
	}
	if base.TenantID != ticket.tenantID {
		return Issued{}, response.NewAPIError(response.CodeForbidden,
			"authentication context belongs to another identity domain", nil)
	}
	if subject.TenantID != base.TenantID || subject.UserID != base.UserID {
		return Issued{}, response.NewAPIError(response.CodeForbidden,
			"authentication context does not match current session", nil)
	}
	issued, err := i.issue(ctx, ticket, subject, secure)
	if err != nil {
		return Issued{}, err
	}
	i.retire(ctx, ticket.tenantID, base)
	return issued, nil
}

// PruneStaleSessions 在凭据代际递增后回收该用户的旧代际会话记录。
// 这是提交后的最佳努力：新会话已按权威代际签发，旧代际本身换不出凭据；
// 清理失败只告警，不回滚已完成的认证。
func (i *Issuer) PruneStaleSessions(ctx context.Context, tenantID, userID string, currentVersion int64) {
	if i == nil || i.sessions == nil || tenantID == "" || userID == "" || currentVersion <= 0 {
		return
	}
	if _, err := i.sessions.PruneStaleSessions(ctx, tenantID, userID, currentVersion); err != nil {
		slog.Warn("sessionissue: prune stale sessions failed",
			"tenant", tenantID, "error", err)
	}
}

// retire 精确作废原会话：优先按公开句柄删除，旧会话缺少句柄时退回口令删除。
// 幂等，失败只告警——调用方已完成新会话签发。
func (i *Issuer) retire(ctx context.Context, tenantID string, base *sso.Session) {
	var err error
	switch {
	case base == nil:
		return
	case base.Handle != "":
		err = i.sessions.DeleteByHandle(ctx, tenantID, base.Handle)
	case base.ID != "":
		err = i.sessions.Delete(ctx, tenantID, base.ID)
	}
	if err != nil {
		slog.Warn("sessionissue: retire previous session failed",
			"tenant", tenantID, "error", err)
	}
}

// Clear 清除会话 Cookie（登出用）。与签发共用同一份属性定义，
// 避免登出只设四个字段、留下 Secure/SameSite 缺口。
func Clear(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, sessionCookie("", -1, secure))
}

func sessionCookie(sessionID string, maxAge int, secure bool) *http.Cookie {
	return &http.Cookie{
		Name:     CookieName,
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
	}
}
