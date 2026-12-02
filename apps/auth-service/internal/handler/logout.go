package handler

import (
	"context"
	"net/http"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// logoutEvidence 是来自可信主体解析器的登出证据。
// 它只描述「谁、哪一个目标」，不描述撤销范围；范围由 Resolve 唯一决定。
type logoutEvidence struct {
	TenantID  string
	UserID    string
	SessionID string
	JTI       string
	Trust     SubjectTrust
}

// cookiePolicy 是调用方声明的 Cookie 清除策略，而不是复制出来的第二套登出逻辑。
type cookiePolicy int

const (
	// clearCookieAlways：退出当前登录时无条件清除本浏览器 Cookie。
	clearCookieAlways cookiePolicy = iota
	// clearCookieOnlyIfMatches：RP-Initiated Logout 只清除真正被关闭的会话 Cookie。
	clearCookieOnlyIfMatches
)

// logout 把「证据 → 范围 → 撤销 → 通知 → Cookie」作为一个有序模块拥有。
// 本地撤销始终权威并先于通知；撤销失败立即上抛 503，不做任何后续副作用。
type logout struct {
	revocation platformcred.SubjectRevocation
	notify     func(context.Context, platformcred.Scope, *oidc.Client)
	clear      func(http.ResponseWriter, *http.Request)
	cookieID   func(*http.Request) string
}

func newLogout(
	revocation platformcred.SubjectRevocation,
	notify func(context.Context, platformcred.Scope, *oidc.Client),
	clear func(http.ResponseWriter, *http.Request),
	cookieID func(*http.Request) string,
) *logout {
	return &logout{revocation: revocation, notify: notify, clear: clear, cookieID: cookieID}
}

// Resolve 把可信证据映射到撤销范围。
// JTI 只能落到 TargetToken 并清空 SessionID，任何路径都不从这里推断账号级撤销。
func (l *logout) Resolve(evidence logoutEvidence) (platformcred.Scope, error) {
	scope := platformcred.Scope{
		TenantID: evidence.TenantID, UserID: evidence.UserID,
		SessionID: evidence.SessionID, JTI: evidence.JTI,
		Reason: platformcred.ReasonLogout,
	}
	switch {
	case evidence.SessionID != "" && evidence.Trust == TrustSession:
		scope.Target = platformcred.TargetSession
	case evidence.JTI != "":
		scope.Target = platformcred.TargetToken
		scope.SessionID = ""
	default:
		return platformcred.Scope{}, response.NewAPIError(response.CodeValidation,
			"trusted session or token required for scoped logout", nil)
	}
	return scope, nil
}

// Execute 执行一个已解析的范围：Revoke → 条件 Notify → 条件 Clear。
func (l *logout) Execute(ctx context.Context, w http.ResponseWriter, req *http.Request,
	scope platformcred.Scope, fallback *oidc.Client, policy cookiePolicy) error {
	if l.revocation == nil {
		return response.NewAPIError(response.CodeStateUnavailable, "credential revocation not configured", nil)
	}
	// 本地权威撤销先完成；不可确认时返回 503，绝不继续通知或清 Cookie。
	if err := l.revocation.Revoke(ctx, scope); err != nil {
		return err
	}
	if scope.Target == platformcred.TargetSession && l.notify != nil {
		l.notify(ctx, scope, fallback)
	}
	if l.clear != nil && l.shouldClear(req, scope, policy) {
		l.clear(w, req)
	}
	return nil
}

func (l *logout) shouldClear(req *http.Request, scope platformcred.Scope, policy cookiePolicy) bool {
	if policy == clearCookieAlways {
		return true
	}
	return scope.SessionID != "" && l.cookieID != nil && l.cookieID(req) == scope.SessionID
}

// RevokeAll 是显式的账号级下线：只有调用它才会递增账号凭据代际。
// 它复用 Execute 的固定顺序，但不带任何按会话通知。
func (l *logout) RevokeAll(ctx context.Context, w http.ResponseWriter, req *http.Request,
	tenantID, userID string) error {
	return l.Execute(ctx, w, req, platformcred.Scope{
		TenantID: tenantID, UserID: userID,
		Target: platformcred.TargetAccount, Reason: platformcred.ReasonLogoutAll,
	}, nil, clearCookieAlways)
}
