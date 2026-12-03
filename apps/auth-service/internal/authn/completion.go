package authn

import "errors"

// ErrStaleEvidence 表示原始认证证据的凭据代际已不再有效：必须重新认证，
// 不能把当前账号代际静默搬到旧证据上（ADR-0005 / ADR-0008）。
var ErrStaleEvidence = errors.New("authn: original credential generation is no longer valid")

// AccountState 是权威账号在 completion 时点的状态。
// Active 同时覆盖账号可认证状态与状态读取失败后的 fail-closed 结果。
type AccountState struct {
	CredentialVersion int64
	Active            bool
}

// Completion 拥有 Authentication Context 完成时的代际判定：
// 原证据必须仍然有效；只有已确认的认证器绑定才能引入新的代际。
type Completion struct{}

// AuthorizeOriginal 校验本次证据记录的原始代际仍是账号当前代际。
func (Completion) AuthorizeOriginal(subject Context, current AccountState) error {
	if subject.CredentialVersion <= 0 || !current.Active ||
		current.CredentialVersion <= 0 || current.CredentialVersion != subject.CredentialVersion {
		return ErrStaleEvidence
	}
	return nil
}

// Completed 在交付前裁定证据的代际。
// transition 只能是「已确认认证器绑定」这一显式事实；普通完成与 step-up
// 都必须沿用原代际，期间发生变化则拒绝交付，不创建新的登录会话。
func (c Completion) Completed(subject Context, current AccountState, transition bool) (Context, error) {
	if !transition {
		if err := c.AuthorizeOriginal(subject, current); err != nil {
			return Context{}, err
		}
		return subject, nil
	}
	if !current.Active || current.CredentialVersion <= 0 {
		return Context{}, ErrStaleEvidence
	}
	next := subject
	next.CredentialVersion = current.CredentialVersion
	return next, nil
}
