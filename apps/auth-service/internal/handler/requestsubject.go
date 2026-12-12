package handler

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// SubjectTrust 标识主体的凭证来源，是调用方唯一需要理解的「信任级别」。
type SubjectTrust string

const (
	TrustSession SubjectTrust = "sso_session" // SSO Cookie + 有效会话
	TrustBearer  SubjectTrust = "bearer"      // 已验签的 Bearer Token
)

// Subject 是一次请求解析出的已认证主体。
type Subject struct {
	TenantID string
	UserID   string
	Trust    SubjectTrust
	// Session 仅在 SSO 会话路径非空，携带原认证的真实事实（方法/时间/UV）。
	// 补充认证与确认认证器需要它来「在原有证据上追加」，而不是重新推断保证。
	Session *sso.Session
	// 以下三项是可信撤销目标：来自已验证会话或已验签 Token，
	// 不能由请求体/Header 中的自由字段填充。
	// SessionHandle 是会话的公开句柄（不是 iam_sso Cookie 的值）：它会被写进
	// token 的 sid 与撤销范围，因此必须是可公开的值。
	SessionHandle string
	FamilyID      string
	JTI           string
}

// SubjectPolicy 声明端点接受哪种信任级别。它取代了散落在各 handler 里的
// 「只认 Cookie / Cookie 或 Bearer」判断——这些判断全部收进 Resolve 的 implementation。
type SubjectPolicy int

const (
	// SubjectSessionOnly：仅接受有效 SSO 会话（MFA / WebAuthn 等已登录态端点）。
	SubjectSessionOnly SubjectPolicy = iota
	// SubjectSessionOrBearer：接受 SSO 会话或 Bearer Token（登出需兼容 SDK）。
	SubjectSessionOrBearer
)

// tokenVerifier 是 Bearer 凭证的 port；生产由 *oidc.KeyManager 满足，
// 测试可用签名后的真 token 走同一个 seam。
type tokenVerifier interface {
	VerifyToken(ctx context.Context, token string) (oidc.TokenClaims, error)
}

// SubjectResolver 是认证域内唯一的请求主体解析 module。
//
// interface 只有 Resolve 一条：传入请求与信任策略，返回已验证的 Subject。
// implementation 内部完成 header 租户解析、SSO Cookie 会话查找、Bearer 验签、
// 凭证冲突检测与错误码映射——信任规则不再是调用方知识。
//
// 关于 header 与 token tid 的张力（评审点名需重开）：
// 认证域内 X-Tenant-ID 是「租户命名空间选择器」，不是身份权威——会话以
// (tenantID, sessionID) 复合键存储，伪造 header 无法命中他人会话；Bearer 路径
// 则要求 claims.tid 与 header 一致。管理域（admin-apiserver）只认 token tid、
// 拒绝 header，是另一种更高信任级别，见 middleware.go。二者并不矛盾：
// 它们由 policy 区分，而非各自散落实现。
type SubjectResolver struct {
	sessions sso.Store
	keys     tokenVerifier
}

func NewSubjectResolver(sessions sso.Store, keys tokenVerifier) *SubjectResolver {
	return &SubjectResolver{sessions: sessions, keys: keys}
}

// Resolve 按 policy 从请求解析主体。所有凭证解析、验证与错误映射都在此完成。
func (r *SubjectResolver) Resolve(req *http.Request, policy SubjectPolicy) (*Subject, *response.APIError) {
	tenantID := strings.TrimSpace(req.Header.Get("X-Tenant-ID"))
	if tenantID == "" {
		return nil, response.NewAPIError(response.CodeTenantMissing, "X-Tenant-ID header is required", nil)
	}
	ctx := req.Context()
	headerUser := strings.TrimSpace(req.Header.Get("X-User-ID"))

	// SSO Session adapter：按 (tenantID, cookieID) 复合键查会话。
	session, sessionErr := r.resolveSession(ctx, tenantID, req)
	sessionUser := ""
	if session != nil {
		sessionUser = session.UserID
	}

	if policy == SubjectSessionOnly {
		if sessionErr != nil {
			return nil, sessionErr
		}
		return &Subject{TenantID: tenantID, UserID: sessionUser, Trust: TrustSession,
			Session: session, SessionHandle: session.Handle}, nil
	}

	// 登出策略允许「Cookie 缺失/失效 → 退到 Bearer」，但「存储不可用」不是
	// 「没有会话」：此时无法确认 Cookie 会话是否仍然有效，任何撤销路径都必须
	// fail-closed，不能借 Bearer 继续执行一次目标不确定的登出。
	if sessionErr != nil && sessionErr.Code == response.CodeStateUnavailable {
		return nil, sessionErr
	}

	// Bearer adapter：验签并检查 claims.tid 与 header 一致。
	var claims oidc.TokenClaims
	hasBearer := false
	if r.keys != nil {
		if h := req.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			var c oidc.TokenClaims
			var err error
			if verifier, ok := r.keys.(interface {
				VerifyAccessToken(context.Context, string, string) (oidc.TokenClaims, error)
			}); ok {
				c, err = verifier.VerifyAccessToken(ctx, strings.TrimPrefix(h, "Bearer "), oidc.UserinfoAudience)
			} else {
				c, err = r.keys.VerifyToken(ctx, strings.TrimPrefix(h, "Bearer "))
			}
			switch {
			case err == nil:
				claims, hasBearer = c, true
			case errors.Is(err, oidc.ErrRevocationUnavailable):
				// 撤销存储不可用 → 无法确认 token 是否已被撤销，必须 fail-closed。
				// 降级成「没有 Bearer」会让请求落到 403「需要登出身份」，把基础设施
				// 故障说成调用方未认证；这里显式 503，不进入任何降级路径。
				return nil, response.NewAPIError(response.CodeStateUnavailable,
					"token revocation state is temporarily unavailable", nil)
			}
		}
	}

	userID := sessionUser
	if sessionUser != "" && headerUser != "" && headerUser != sessionUser {
		return nil, response.NewAPIError(response.CodeForbidden, "logout identity mismatch", nil)
	}
	// Cookie 与 Bearer 同时存在时，两个凭证必须指向同一主体：否则既不能用
	// Cookie 会话吞掉 Bearer 的撤销目标，也不能让 Bearer 改写 Cookie 会话的范围。
	if session != nil && hasBearer {
		if claims.Subject != "" && claims.Subject != sessionUser ||
			claims.TenantID != "" && claims.TenantID != tenantID {
			return nil, response.NewAPIError(response.CodeForbidden,
				"session and bearer identity conflict", nil)
		}
	}
	if userID == "" && headerUser != "" {
		if !hasBearer || claims.Subject != headerUser || (claims.TenantID != "" && claims.TenantID != tenantID) {
			return nil, response.NewAPIError(response.CodeForbidden, "logout identity is not verified", nil)
		}
		userID = headerUser
	}
	if userID == "" && hasBearer && claims.TenantID == tenantID {
		userID = claims.Subject
	}
	if userID == "" {
		return nil, response.NewAPIError(response.CodeForbidden, "logout identity is required", nil)
	}

	trust := TrustBearer
	if sessionUser != "" {
		trust = TrustSession
	}
	target := Subject{TenantID: tenantID, UserID: userID, Trust: trust, Session: session}
	// Cookie 会话是权威登出目标：Bearer 只能在该请求没有会话时提供目标，
	// 绝不能覆盖会话句柄——否则 claims.sid 会把登出范围从本浏览器会话
	// 挪到 token 所属的任意会话，而真正的 Cookie 会话保持有效。
	if session != nil {
		target.SessionHandle = session.Handle
	} else if hasBearer {
		target.SessionHandle, target.FamilyID, target.JTI = claims.SessionID, claims.FamilyID, claims.JTI
	}
	return &target, nil
}

// resolveSession 是 SSO 会话凭证的内部 adapter。错误模式（未登录 / 会话失效 /
// 存储不可用）在此映射；登出策略会吞掉这些错误继续尝试 Bearer。
func (r *SubjectResolver) resolveSession(ctx context.Context, tenantID string, req *http.Request) (*sso.Session, *response.APIError) {
	if r.sessions == nil {
		return nil, response.NewAPIError(response.CodeInternal, "SSO session store not configured", nil)
	}
	cookie, err := req.Cookie(sessionissue.CookieName)
	if err != nil || cookie.Value == "" {
		return nil, response.NewAPIError(response.CodeUnauthorized, "SSO session required", nil)
	}
	sess, err := r.sessions.Get(ctx, tenantID, cookie.Value)
	// 顺序即语义：ErrNoSession 是「这个会话不存在/已失效」，其余错误是
	// 「无法读取会话状态」。先判 ErrNoSession 会把 Redis/DB 故障说成 401，
	// 让调用方以为是自己没登录，而不是基础设施不可用（fail-closed 503）。
	if errors.Is(err, sso.ErrNoSession) {
		return nil, response.NewAPIError(response.CodeUnauthorized, "SSO session invalid", nil)
	}
	if err != nil {
		apiErr := response.NewAPIError(response.CodeStateUnavailable,
			"SSO session state is temporarily unavailable", nil)
		apiErr.Cause = err
		return nil, apiErr
	}
	if sess == nil {
		// 契约保证缺失会话返回 ErrNoSession；adapter 若返回 (nil, nil)，
		// 同样不能当作有效会话继续。
		return nil, response.NewAPIError(response.CodeUnauthorized, "SSO session invalid", nil)
	}
	return sess, nil
}
