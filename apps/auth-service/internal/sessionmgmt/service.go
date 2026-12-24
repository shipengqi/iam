// Package sessionmgmt 是会话/设备管理的深模块：列会话、撤销单个会话、
// 撤销其他设备。调用方只提供可信的 tenantID/userID 与目标会话 ID，
// 模块拥有归属校验、撤销范围与 fail-closed 错误语义。
//
// 边界：
//   - 不做认证：tenantID/userID 必须由入口从会话 Cookie 或管理员授权上下文
//     解析，模块不信任调用方传入的身份声明来自浏览器。
//   - 不重建撤销顺序：sid 撤销标记（critical）与会话删除（secondary）全部
//     委托 credentialrevocation.SubjectRevocation 的 TargetSession 展开。
//   - 列表只用于展示；展示的会话不等于授权事实，撤销对象必须重新校验归属。
package sessionmgmt

import (
	"context"
	"errors"

	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// ErrNotFound 表示目标会话不属于该用户/租户或已不存在；对调用方是不变量，不泄漏内部细节。
var ErrNotFound = errors.New("sessionmgmt: session not found")

// View 是设备列表的展示视图：只有可读字段，不含可用于授权的事实。
//
// ID 是会话的公开句柄（sso.Session.Handle），不是 iam_sso Cookie 的值。
// 列表响应会穿过浏览器 JS 与代理日志，因此这里绝不出现口令。
type View struct {
	ID          string `json:"id"`
	IP          string `json:"ip,omitempty"`
	UserAgent   string `json:"user_agent,omitempty"`
	CreatedAt   string `json:"created_at"`
	ExpiresAt   string `json:"expires_at"`
	Current     bool   `json:"current"` // 是否是发起本次请求的会话
	AuthTime    string `json:"auth_time,omitempty"`
	MethodCount int    `json:"method_count"`
}

// Service 是会话管理深模块。
type Service struct {
	sessions    sso.Store
	revocations platformcred.SubjectRevocation
	onRevoked   func(ctx context.Context, tenantID, userID, handle string)
}

// Deps 是构造依赖：sessions 与 revocations 必需，缺失在构造期失败。
// OnRevoked 为可选通知回调（如触发 Back-Channel Logout），仅在本地权威撤销成功后调用。
type Deps struct {
	Sessions    sso.Store
	Revocations platformcred.SubjectRevocation
	OnRevoked   func(ctx context.Context, tenantID, userID, handle string)
}

func New(deps Deps) (*Service, error) {
	if deps.Sessions == nil || deps.Revocations == nil {
		return nil, errors.New("sessionmgmt: sessions and revocations are required")
	}
	return &Service{sessions: deps.Sessions, revocations: deps.Revocations, onRevoked: deps.OnRevoked}, nil
}

// List 返回用户在租户下仍存活的会话展示列表。currentHandle 由入口从可信会话
// 解析得到（会话句柄，不是 Cookie 值），仅用于标记当前设备；不属于该用户的
// 会话不会出现。
func (s *Service) List(ctx context.Context, tenantID, userID, currentHandle string) ([]View, error) {
	if tenantID == "" || userID == "" {
		return nil, response.NewAPIError(response.CodeValidation, "tenant and user are required", nil)
	}
	sessions, err := s.sessions.ListByUser(ctx, tenantID, userID)
	if err != nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "session store unavailable", nil)
	}
	views := make([]View, 0, len(sessions))
	for _, sess := range sessions {
		v := View{
			ID: sess.Handle, IP: sess.IP, UserAgent: sess.UserAgent,
			CreatedAt:   sess.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
			ExpiresAt:   sess.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"),
			Current:     sess.Handle == currentHandle,
			MethodCount: len(sess.Methods),
		}
		if !sess.AuthTime.IsZero() {
			v.AuthTime = sess.AuthTime.UTC().Format("2006-01-02T15:04:05Z")
		}
		views = append(views, v)
	}
	return views, nil
}

// Revoke 撤销一个指定会话。撤销对象必须属于 tenantID/userID，
// 不能因为知道别人的 session handle 就跨用户撤销。
// handle 是公开句柄：即便它出现在日志或响应里，也无法用来冒充该会话。
func (s *Service) Revoke(ctx context.Context, tenantID, userID, handle string) error {
	sess, err := s.sessions.GetByHandle(ctx, tenantID, handle)
	if errors.Is(err, sso.ErrNoSession) {
		return ErrNotFound
	}
	if err != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "session store unavailable", nil)
	}
	if sess.UserID != userID {
		return ErrNotFound
	}
	return s.revokeSession(ctx, tenantID, userID, sess.Handle)
}

// RevokeOthers 撤销当前会话之外的所有会话；currentHandle 必须仍有效且属于该用户，
// 否则拒绝（不能靠伪造当前会话句柄撤销全部设备）。
func (s *Service) RevokeOthers(ctx context.Context, tenantID, userID, currentHandle string) (int, error) {
	current, err := s.sessions.GetByHandle(ctx, tenantID, currentHandle)
	if errors.Is(err, sso.ErrNoSession) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, response.NewAPIError(response.CodeStateUnavailable, "session store unavailable", nil)
	}
	if current.UserID != userID {
		return 0, ErrNotFound
	}
	sessions, err := s.sessions.ListByUser(ctx, tenantID, userID)
	if err != nil {
		return 0, response.NewAPIError(response.CodeStateUnavailable, "session store unavailable", nil)
	}
	count := 0
	for _, sess := range sessions {
		if sess.Handle == currentHandle {
			continue
		}
		if err := s.revokeSession(ctx, tenantID, userID, sess.Handle); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

// revokeSession 的 handle 同时是撤销范围里的 sid：claims 的 sid、Back-Channel
// 的 logout token 与这里必须是同一个公开句柄，否则撤销标记落不到 token 上。
func (s *Service) revokeSession(ctx context.Context, tenantID, userID, handle string) error {
	err := s.revocations.Revoke(ctx, platformcred.Scope{
		TenantID: tenantID, UserID: userID, SessionID: handle,
		Target: platformcred.TargetSession, Reason: platformcred.ReasonLogout,
	})
	if err == nil {
		if s.onRevoked != nil {
			s.onRevoked(ctx, tenantID, userID, handle)
		}
		return nil
	}
	// 生产 seam 契约保证 503；这里再把未知错误折叠成同一形状，
	// 避免某个 adapter 的原生错误泄漏成 500 或被当成「已撤销」。
	var api *response.APIError
	if errors.As(err, &api) {
		return api
	}
	return response.NewAPIError(response.CodeStateUnavailable, "session revocation unavailable", nil)
}
