package consumer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
)

// AuditCodec 是审计事件的唯一编码 module。写入（sink）与校验（verifier）
// 两个 adapter 共用这一条 seam：事件 ↔ 审计行的投影、metadata 打包与
// 链哈希都收在它后面，打包规则不再泄漏到调用点，也不在两处镜像。
// 编码规则必须稳定：改一次会让所有历史行无法重算。
type AuditCodec struct{}

// Encode 把审计事件投影为审计行的语义字段。audit_logs 没有 outcome /
// occurred_at 独立列，统一与业务 details 一起进 canonical metadata；
// details 为 nil 时规范化为 {}，让同一事件总是得到同一行。
// Sequence / Hash 由写入方在事务内分配，不属于编码规则。
func (c AuditCodec) Encode(event notify.AuditEvent) (domain.AuditLog, error) {
	details := make(map[string]any, len(event.Details)+2)
	for k, v := range event.Details {
		details[k] = v
	}
	details["outcome"] = event.Outcome
	details["occurred_at"] = event.OccurredAt.UTC().Format(time.RFC3339Nano)
	metadata, err := json.Marshal(details)
	if err != nil {
		return domain.AuditLog{}, err
	}
	actorType := "user"
	if event.ActorID == "" {
		actorType = "system"
	}
	return domain.AuditLog{
		TenantID: event.TenantID, EventID: event.ID,
		ActorID: event.ActorID, ActorType: actorType,
		Action: event.Action, Target: event.Resource, IP: event.IP,
		UserAgent: event.UserAgent, Metadata: string(metadata),
		CreatedAt: event.OccurredAt,
	}, nil
}

// Decode 是 Encode 的逆：从审计行还原事件，拆出 outcome / occurred_at
// 并把剩余字段还原为业务 details。供 verifier 重算哈希。
func (c AuditCodec) Decode(row domain.AuditLog) (notify.AuditEvent, error) {
	details := map[string]any{}
	if row.Metadata != "" {
		if err := json.Unmarshal([]byte(row.Metadata), &details); err != nil {
			return notify.AuditEvent{}, err
		}
	}
	outcome, _ := details["outcome"].(string)
	occurred := row.CreatedAt
	if raw, ok := details["occurred_at"].(string); ok {
		if parsed, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			occurred = parsed.UTC()
		}
	}
	delete(details, "outcome")
	delete(details, "occurred_at")
	return notify.AuditEvent{
		ID: row.EventID, TenantID: row.TenantID, ActorID: row.ActorID,
		Action: row.Action, Resource: row.Target, Outcome: outcome,
		IP: row.IP, UserAgent: row.UserAgent, Details: details,
		OccurredAt: occurred,
	}, nil
}

// Hash 计算链节点：前序哈希 + 事件关键字段 + 业务 details 的规范 JSON。
// 与 Encode 一致，nil details 规范化为 {}，所以重放得到相同节点。
func (c AuditCodec) Hash(prev string, event notify.AuditEvent) string {
	return hashNode(prev, event, canonicalDetails(event.Details))
}

// HashLegacy 显式编码 pre-F2 的历史规则：缺失的 details map 被当作 JSON
// null 而不是 {}。仅 VerifyRow 在兼容历史行时调用，不可用于新行。
func (c AuditCodec) HashLegacy(prev string, event notify.AuditEvent) string {
	return hashNode(prev, event, nil)
}

// VerifyRow 重算一行审计的链节点。先按当前规范（Hash），再对无业务
// details 的行按 pre-F2 规则（HashLegacy）重试。返回重算出的哈希供
// verifier 比较；无法匹配时返回 error。verifier 不接触任何打包细节。
func (c AuditCodec) VerifyRow(prev string, row domain.AuditLog) (string, error) {
	event, err := c.Decode(row)
	if err != nil {
		return "", err
	}
	if hash := c.Hash(prev, event); hash == row.Hash {
		return hash, nil
	}
	// Pre-F2 rows hashed an absent details map as JSON null.
	if len(event.Details) == 0 {
		if hash := c.HashLegacy(prev, event); hash == row.Hash {
			return hash, nil
		}
	}
	return "", fmt.Errorf("audit hash mismatch: want %s, got %s", row.Hash, c.Hash(prev, event))
}

func canonicalDetails(details map[string]any) map[string]any {
	if details == nil {
		return map[string]any{}
	}
	return details
}

func hashNode(prev string, event notify.AuditEvent, details map[string]any) string {
	encoded, _ := json.Marshal(details)
	payload := strings.Join([]string{
		prev, event.ID, event.TenantID, event.ActorID, event.Action,
		event.Resource, event.Outcome,
		event.OccurredAt.UTC().Format("2006-01-02T15:04:05.000000000Z"),
		string(encoded),
	}, "|")
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}
