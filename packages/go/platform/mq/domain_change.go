package mq

import (
	"encoding/json"
	"errors"
	"fmt"
)

// EventDomainChanged 是 UoW 提交后写入 audit 主题的业务事实类型。
const EventDomainChanged = "domain.changed"

// ErrDomainChangeFields 表示 domain.changed 缺少路由所需的 action 或 tenant。
var ErrDomainChangeFields = errors.New("mq: domain change requires action and tenant")

// DomainChange 是 domain.changed 的唯一载荷类型。它包含策略代际事实以及
// 产生该事实的可信 actor / identity domain / operation / outcome；producer
// 与 consumer 共用这一类型，不再各自声明近似字段。
type DomainChange struct {
	Action           string   `json:"action"`
	ActorID          string   `json:"actor_id,omitempty"`
	IdentityTenantID string   `json:"identity_tenant_id"`
	OperationID      string   `json:"operation_id,omitempty"`
	Outcome          string   `json:"outcome"`
	Affected         []string `json:"affected"`
	Version          int64    `json:"version"`
	Reload           bool     `json:"reload"`
	TenantID         string   `json:"tenant_id"`
}

// EncodeDomainChange 把已提交事实编码为 outbox 载荷。Outcome 留空时默认为
// committed；action 与 tenant 缺失直接拒绝，避免产生无法审计的事实。
func EncodeDomainChange(change DomainChange) (json.RawMessage, error) {
	if change.Action == "" || change.TenantID == "" {
		return nil, ErrDomainChangeFields
	}
	if change.Outcome == "" {
		change.Outcome = "committed"
	}
	payload, err := json.Marshal(change)
	if err != nil {
		return nil, fmt.Errorf("mq: encode domain change: %w", err)
	}
	return payload, nil
}

// DecodeDomainChange 是编码的逆向 seam。历史 outbox 行缺少 reload / tenant_id
// 等新字段，所以缺省值在这里集中处理：tenant 取事件信封值，outcome 取
// committed；缺 action 或最终 tenant 仍 fail-closed。
func DecodeDomainChange(payload json.RawMessage, tenantID string) (DomainChange, error) {
	var change DomainChange
	if err := json.Unmarshal(payload, &change); err != nil {
		return DomainChange{}, fmt.Errorf("mq: decode domain change: %w", err)
	}
	if change.Outcome == "" {
		change.Outcome = "committed"
	}
	if tenantID == "" {
		tenantID = change.TenantID
	}
	if change.Action == "" || tenantID == "" {
		return DomainChange{}, ErrDomainChangeFields
	}
	change.TenantID = tenantID
	return change, nil
}
