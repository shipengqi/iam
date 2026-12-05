package accountrecovery

import "github.com/iam-platform/iam/packages/go/domain"

// emailRequirement 是恢复/验证链路对邮箱渠道的最低要求。
// 四个入口只声明要求，不自行组合账号状态与邮箱验证状态。
type emailRequirement uint8

const (
	// emailIgnored 只要求账号可用：令牌消费路径不依赖邮箱渠道。
	emailIgnored emailRequirement = iota
	// emailPresent 要求存在任意邮箱，验证状态由调用方另判（管理员兜底路径）。
	emailPresent
	// emailUnverified 要求存在尚未验证的邮箱（重发验证）。
	emailUnverified
	// emailVerified 要求存在已验证邮箱（找回密码）。
	emailVerified
)

// eligible 是账号可恢复资格的唯一判据：账号必须可认证，邮箱渠道满足声明的要求。
// 账号不存在、停用或已删除对所有要求都不可达；nil 用户走同一结果，调用点无需
// 再写 `user == nil || !user.CanAuthenticate()` 这类本地变体。
func eligible(u *domain.User, req emailRequirement) bool {
	if u == nil || !u.CanAuthenticate() {
		return false
	}
	switch req {
	case emailIgnored:
		return true
	case emailPresent:
		return u.Email != ""
	case emailUnverified:
		return u.Email != "" && u.EmailVerifiedAt == nil
	case emailVerified:
		return u.Email != "" && u.EmailVerifiedAt != nil
	default:
		return false
	}
}

// alreadyVerified 是管理员兜底路径的「已验证」冲突判据；与资格判据同源，
// 调用点不得直接读 EmailVerifiedAt 另造一份。
func alreadyVerified(u *domain.User) bool {
	return u != nil && u.EmailVerifiedAt != nil
}
