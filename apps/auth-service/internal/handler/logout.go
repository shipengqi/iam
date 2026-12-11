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
}

func newLogout(
	revocation platformcred.SubjectRevocation,
	notify func(context.Context, platformcred.Scope, *oidc.Client),
	clear func(http.ResponseWriter, *http.Request),
) *logout {
	return &logout{revocation: revocation, notify: notify, clear: clear}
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
//
// cookieSessionHandle 是本次请求携带的 iam_sso Cookie 所指向的会话句柄（无 Cookie
// 或无法解析时为空）。它必须由入口在撤销前解析：撤销之后会话已删除，再查只能得到
// 「不存在」，会让「只清除被关闭会话的 Cookie」永远判否。
func (l *logout) Execute(ctx context.Context, w http.ResponseWriter, req *http.Request,
	scope platformcred.Scope, fallback *oidc.Client, policy cookiePolicy, cookieSessionHandle string) error {
	// 本地权威撤销先完成；不可确认时返回 503，绝不继续通知或清 Cookie。
	if err := l.revocation.Revoke(ctx, scope); err != nil {
		return err
	}
	if scope.Target == platformcred.TargetSession && l.notify != nil {
		l.notify(ctx, scope, fallback)
	}
	if l.clear != nil && shouldClear(scope, policy, cookieSessionHandle) {
		l.clear(w, req)
	}
	return nil
}

// shouldClear 判定本次是否清除浏览器 Cookie。句柄是公开值：这里比较的是
// 「Cookie 指向的会话」与「被撤销的会话」是不是同一个，而不是比较口令。
func shouldClear(scope platformcred.Scope, policy cookiePolicy, cookieSessionHandle string) bool {
	if policy == clearCookieAlways {
		return true
	}
	return cookieSessionHandle != "" && cookieSessionHandle == scope.SessionID
}

// RevokeAll 是显式的账号级下线：只有调用它才会递增账号凭据代际。
// 它复用 Execute 的固定顺序，但不带任何按会话通知。
func (l *logout) RevokeAll(ctx context.Context, w http.ResponseWriter, req *http.Request,
	tenantID, userID string) error {
	return l.Execute(ctx, w, req, platformcred.Scope{
		TenantID: tenantID, UserID: userID,
		Target: platformcred.TargetAccount, Reason: platformcred.ReasonLogoutAll,
	}, nil, clearCookieAlways, "")
}
