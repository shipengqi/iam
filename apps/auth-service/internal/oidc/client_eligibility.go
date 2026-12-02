package oidc

// ClientEligibilityReason 是「这个已登记 client 能否为这个目标租户行动」的唯一判定结果。
// 它只表达事实，不携带 HTTP/OAuth 语义：五个调用面各自把 reason 映射成既有错误码，
// 或在不满足能力标志时跳过动作，因此规则不可能在调用点各自长出一个不一致的子集。
type ClientEligibilityReason int

const (
	// ClientEligible 表示已登记、active、目标租户匹配且所需能力齐备。
	ClientEligible ClientEligibilityReason = iota
	// ClientNotRegistered：client 缺失或登记策略读取失败。
	ClientNotRegistered
	// ClientInactive：client 不是 active。
	ClientInactive
	// ClientWrongTenant：client 的登记租户与本次目标租户不一致。
	ClientWrongTenant
	// ClientMissingLogoutURI：缺少 Back-Channel Logout 登记地址。
	ClientMissingLogoutURI
	// ClientSessionRequired：client 要求登录会话 ID，但本次无法证明登录会话。
	ClientSessionRequired
)

const ClientStatusActive = "active"

// ClientEligibility 是判定「这个已登记 client 能否为这个目标租户行动」的深模块。
// 它把四类事实收拢到一处：已登记（Client/LookupErr）、active（Status）、
// 目标租户匹配（TargetTenant）、能力标志（NeedLogoutURI / NeedSessionID + SessionID）。
// interface 很小：一个值对象加一个 Decide；调用点不再写任何内联子集条件。
//
// TargetTenant 为空表示该调用面没有目标租户上下文，跳过租户比对；能拿到目标租户的
// 调用面必须显式传入，避免「忘记比对租户」这一历史不一致。
type ClientEligibility struct {
	// Client 是已登记策略；nil 表示未登记。
	Client *Client
	// LookupErr 是读取登记策略的错误；非 nil 等价于未登记。
	LookupErr error
	// TargetTenant 是本次行动作用的业务租户（目标租户）。
	TargetTenant string
	// NeedLogoutURI 要求 Back-Channel Logout 能力，即登记了 logout 地址。
	NeedLogoutURI bool
	// NeedSessionID 启用 sid-required 规则：要求登录会话标识的 client 在无 sid 时不可用。
	NeedSessionID bool
	// SessionID 是本次登录会话标识，供 sid-required 规则判定。
	SessionID string
}

// Decide 返回唯一的判定结果。检查顺序即规则优先级：
// 已登记 → active → 目标租户匹配 → 能力标志。
func (e ClientEligibility) Decide() ClientEligibilityReason {
	if e.LookupErr != nil || e.Client == nil {
		return ClientNotRegistered
	}
	if e.Client.Status != ClientStatusActive {
		return ClientInactive
	}
	if e.TargetTenant != "" && e.Client.TenantID != e.TargetTenant {
		return ClientWrongTenant
	}
	if e.NeedLogoutURI && e.Client.BackChannelLogoutURI == "" {
		return ClientMissingLogoutURI
	}
	if e.NeedSessionID && e.Client.BackChannelLogoutSessionRequired && e.SessionID == "" {
		return ClientSessionRequired
	}
	return ClientEligible
}
