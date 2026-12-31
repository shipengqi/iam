package oauthauthorization

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
)

// OIDC Core §3.1.2.1 的认证请求约束。JAR（request/request_uri）、response_mode 变体、
// claims 参数仍不支持，保留在调用方原有的拒绝列表中；本模块只经营已声明支持的子集。
var (
	ErrStepUpUnsupported = errors.New("oidc: unsupported authentication request parameter")
	ErrStepUpRequired    = errors.New("oidc: authentication requirement not satisfied")
)

const acrMFA = "urn:iam:acr:mfa"

// StepUpRequest 是从 /authorize 参数解析出的认证保证要求，不含身份声明。
// login_hint / id_token_hint 只在登录页预填，不参与主体判定（避免伪造）。
type StepUpRequest struct {
	PromptNone  bool
	PromptLogin bool
	MaxAge      *int64
	RequireMFA  bool
	LoginHint   string
	IDTokenHint string
}

// ParseStepUp 解析并校验参数；未知 prompt/acr、非法 max_age 或将 prompt=none 与其他值混用直接拒绝。
func ParseStepUp(q url.Values) (StepUpRequest, error) {
	var out StepUpRequest
	for _, p := range strings.Fields(q.Get("prompt")) {
		switch p {
		case "none":
			out.PromptNone = true
		case "login":
			out.PromptLogin = true
		default:
			return out, ErrStepUpUnsupported
		}
	}
	// OIDC Core §3.1.2.1：prompt 含 none 时不得与其他 prompt 值组合。
	if out.PromptNone && out.PromptLogin {
		return out, ErrStepUpUnsupported
	}
	if raw := strings.TrimSpace(q.Get("max_age")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			return out, ErrStepUpUnsupported
		}
		out.MaxAge = &n
	}
	for _, acr := range strings.Fields(q.Get("acr_values")) {
		switch acr {
		case acrMFA:
			out.RequireMFA = true
		default:
			return out, ErrStepUpUnsupported
		}
	}
	out.LoginHint = strings.TrimSpace(q.Get("login_hint"))
	out.IDTokenHint = strings.TrimSpace(q.Get("id_token_hint"))
	return out, nil
}

// Satisfied 判断当前认证事实是否满足要求。
// fresh 表示本次主体来自一次性授权事务（托管登录页刚完成认证），
// 而不是复用的 SSO 会话——prompt=login 只接受 fresh。
func (r StepUpRequest) Satisfied(ctx authn.Context, fresh bool, now time.Time) bool {
	if r.PromptLogin && !fresh {
		return false
	}
	if r.MaxAge != nil {
		if ctx.AuthTime.IsZero() || now.Sub(ctx.AuthTime) > time.Duration(*r.MaxAge)*time.Second {
			return false
		}
	}
	if r.RequireMFA && !authn.SatisfiesMultiFactor(ctx) {
		return false
	}
	return true
}
