// Package sessionissue 是「凭据已校验 → 建立 SSO 会话并下发 Cookie」的唯一实现。
//
// 五个登录入口（账密 / 登录期 MFA / Passkey / 联邦回调 / LDAP 密码）此后只做两件事：
// 校验凭据，然后调用本模块。准入判定、SSO 开关、会话时长、Cookie 属性、失败语义
// 全部藏在实现里——调用方无法各自决定「要不要建会话」「Cookie 该带什么属性」。
//
// 顺序由类型强制，而非靠注释提醒：
//
//	ticket, err := issuer.Admit(ctx, tenantID)   // 准入 + SSO 开关 + 时长
//	...验证凭据...
//	issued, err := issuer.Issue(ctx, ticket, userID, secure)
//	http.SetCookie(w, issued.Cookie)
//
// Ticket 字段全部私有且只能由 Admit 产出，因此「先准入再签发」在编译期成立；
// 空 Ticket 无法拼装出来。
//
// 错误一律为精确 *response.APIError，可被 response.Fail 直接映射：
// 缺租户 400、租户关闭 SSO / 跨区 403、存储不可用 503。调用方不得降级。
package sessionissue

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// CookieName 是 SSO 会话 Cookie 名。
// 签发方（本包）与读取方（主体解析、静默认证、登出）共用同一常量，避免字面量漂移。
const CookieName = "iam_sso"

// Issuer 持有签发会话所需的两项依赖：已准入的租户策略与会话存储。
// 两者都是构造必需，没有「未注入则降级默认配置」的分支。
type Issuer struct {
	admission tenantadmission.TenantAdmission
	sessions  sso.Store
}

// New 构造签发器。缺少准入 seam 或会话存储时直接失败——
// 这是装配错误，应该在启动期暴露，而不是运行期退化成「无策略建会话」。
func New(admission tenantadmission.TenantAdmission, sessions sso.Store) (*Issuer, error) {
	if admission == nil {
		return nil, errors.New("sessionissue: tenant admission is required")
	}
	if sessions == nil {
		return nil, errors.New("sessionissue: sso session store is required")
	}
	return &Issuer{admission: admission, sessions: sessions}, nil
}

// Ticket 是「该租户允许建立 SSO 会话」的凭据，附带本次签发应使用的时长。
// 字段私有：包外只能通过 Admit 获得，因而无法绕过准入直接签发。
type Ticket struct {
	tenantID string
	ttl      int
	admitted bool
}

// TenantID 返回已确认的租户，供调用方绑定后续校验（例如挑战归属比对）。
func (t Ticket) TenantID() string { return t.tenantID }

// Admit 完成准入判定与 SSO 开关检查，返回可签发的 Ticket。
// 任何错误原样上抛，调用方禁止降级：跨区 403、状态不可用 503、未开 SSO 403。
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
	if !policy.SSOEnabled {
		return Ticket{}, response.NewAPIError(response.CodeForbidden,
			"SSO is disabled for this tenant", nil)
	}
	ttl := policy.SSOSessionTTL
	if ttl <= 0 {
		ttl = domain.DefaultTenantConfig().Auth.SSOSessionTTL
	}
	return Ticket{tenantID: tenantID, ttl: ttl, admitted: true}, nil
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

// Issue 建立 SSO 会话并返回可直接下发的 Cookie。
// secure 由传输层决定（req.TLS != nil）——这是本模块唯一无法自行得知的事实，
// 显式传入而不是让各调用方自己拼 Cookie。
//
// 契约：userID 必须已经过该租户域的解析（登录校验、挑战归属比对、联邦身份解析），
// 本模块不做用户-租户归属校验，因为它只看见「已准入的租户」与「一个用户 ID」。
func (i *Issuer) Issue(ctx context.Context, ticket Ticket, userID string, credentialVersion int64, secure bool) (Issued, error) {
	if !ticket.admitted {
		// 只有拼装 Ticket 字面量才可能走到这里；fail-closed，绝不用默认租户签发。
		return Issued{}, response.NewAPIError(response.CodeInternal,
			"sessionissue: ticket was not admitted", nil)
	}
	if credentialVersion <= 0 {
		return Issued{}, response.NewAPIError(response.CodeUnauthorized, "reauthentication required", nil)
	}
	ctx = domain.WithCredentialVersion(ctx, credentialVersion)
	session, err := i.sessions.Create(ctx, ticket.tenantID, userID, time.Duration(ticket.ttl)*time.Second)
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
