package captcha

import (
	"github.com/iam-platform/iam/apps/auth-service/internal/loginrisk"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Entry 标识验证码的使用入口。不同入口的基线要求不同，调用方只报入口名。
type Entry string

const (
	EntryLogin              Entry = "login"
	EntrySSOLogin           Entry = "sso_login"
	EntryPasswordReset      Entry = "password_reset"
	EntryRegister           Entry = "register"
	EntryResendVerification Entry = "resend_verification"
	EntryRebind             Entry = "rebind"
)

func highRiskEntry(e Entry) bool {
	switch e {
	case EntryPasswordReset, EntryRegister, EntryResendVerification, EntryRebind:
		return true
	}
	return false
}

// Required 是「这次要不要、要哪种」的唯一实现。返回空切片表示不需要挑战。
// 登录类入口：风险命中时行为挑战升级取代图像（单请求单挑战）。
// 高风险入口：始终要求一个挑战，两种都关闭时兜底图像（fail-closed）。
func Required(entry Entry, cfg domain.TenantConfig, v loginrisk.Verdict) []Kind {
	auth := cfg.Auth
	if highRiskEntry(entry) {
		if auth.CaptchaBehaviorEnabled {
			return []Kind{KindBehavior}
		}
		return []Kind{KindImage}
	}
	if entry == EntryLogin || entry == EntrySSOLogin {
		if v.Challenge && auth.CaptchaBehaviorEnabled {
			return []Kind{KindBehavior}
		}
		if auth.CaptchaImageEnabled {
			return []Kind{KindImage}
		}
		return nil
	}
	// 未知入口 fail-closed。
	return []Kind{KindImage}
}

// RequiredError 把策略结论映射为统一的「需要挑战」错误；details.kinds
// 是前端唯一的渲染指令。
func RequiredError(kinds []Kind) error {
	if len(kinds) == 0 {
		return nil
	}
	names := make([]string, 0, len(kinds))
	for _, k := range kinds {
		names = append(names, string(k))
	}
	return response.NewAPIError(response.CodeCaptchaRequired,
		"captcha verification required", map[string]any{"kinds": names})
}
