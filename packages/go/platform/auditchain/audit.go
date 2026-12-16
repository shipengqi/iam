// Package auditchain 是审计事件编码、哈希链与签名检查点的唯一实现。
//
// 写入侧（worker 消费端）与读取侧（管理端 verify）共用同一条 seam：
// 编码规则、链哈希规则与校验逻辑只在这里定义一次，杜绝两侧镜像漂移。
// 依赖方向：domain ← platform ← notify/worker/admin-apiserver，
// 因此本包只依赖 domain 与 platform/db，不依赖 notify 的 AuditEvent（见 type alias）。
package auditchain

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
)

// AuditEvent 是结构化审计事件。定义在本包，notify 以类型别名导出，
// 保证 hash/encode 的唯一真相源不被上层包反向依赖。
type AuditEvent struct {
	ID         string         `json:"id"`
	TenantID   string         `json:"tenant_id"`
	ActorID    string         `json:"actor_id"`
	Action     string         `json:"action"`
	Resource   string         `json:"resource"`
	Outcome    string         `json:"outcome"`
	IP         string         `json:"ip,omitempty"`
	UserAgent  string         `json:"user_agent,omitempty"`
	Details    map[string]any `json:"details,omitempty"`
	OccurredAt time.Time      `json:"occurred_at"`
}

// Codec 是审计事件 ↔ 审计行的唯一编码 module。
// 编码规则必须稳定：改一次会让所有历史行无法重算。
type Codec struct{}

// Encode 把审计事件投影为审计行的语义字段。
// Sequence / Hash 由写入方在事务内分配，不属于编码规则。
func (c Codec) Encode(event AuditEvent) (domain.AuditLog, error) {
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

// Decode 是 Encode 的逆：拆出 outcome / occurred_at，剩余字段还原为 details。
func (c Codec) Decode(row domain.AuditLog) (AuditEvent, error) {
	details := map[string]any{}
	if row.Metadata != "" {
		if err := json.Unmarshal([]byte(row.Metadata), &details); err != nil {
			return AuditEvent{}, err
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
	return AuditEvent{
		ID: row.EventID, TenantID: row.TenantID, ActorID: row.ActorID,
		Action: row.Action, Resource: row.Target, Outcome: outcome,
		IP: row.IP, UserAgent: row.UserAgent, Details: details,
		OccurredAt: occurred,
	}, nil
}

// Hash 计算链节点：前序哈希 + 事件关键字段（含 IP/UserAgent）+ 业务 details
// 的规范 JSON，使用带版本域分隔与长度前缀的结构化编码，避免字段边界碰撞。
func (c Codec) Hash(prev string, event AuditEvent) string {
	return hashNodeV2(prev, event, canonicalDetails(event.Details))
}

// HashLegacy 显式编码 pre-F2 的历史规则：字段以 "|" 直接拼接且不含 IP/UA，
// 缺失的 details 被当作 JSON null。仅 VerifyRow 在兼容历史行时调用，不可用于新行。
func (c Codec) HashLegacy(prev string, event AuditEvent) string {
	return hashNodeV1(prev, event, nil)
}

// VerifyRow 重算一行审计的链节点：先按当前 v2 规范，再兼容旧 v1 规则
// （规范 {} 详情与 pre-F2 的 null 详情）。历史行无法事后补算 IP/UA。
func (c Codec) VerifyRow(prev string, row domain.AuditLog) (string, error) {
	event, err := c.Decode(row)
	if err != nil {
		return "", err
	}
	if hash := c.Hash(prev, event); hash == row.Hash {
		return hash, nil
	}
	if hash := hashNodeV1(prev, event, canonicalDetails(event.Details)); hash == row.Hash {
		return hash, nil
	}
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

const chainHashV2Domain = "iam.audit.chain.v2"

func hashNodeV2(prev string, event AuditEvent, details map[string]any) string {
	encoded, _ := json.Marshal(details)
	h := sha256.New()
	writeHashField(h, chainHashV2Domain)
	writeHashField(h, prev)
	writeHashField(h, event.ID)
	writeHashField(h, event.TenantID)
	writeHashField(h, event.ActorID)
	writeHashField(h, event.Action)
	writeHashField(h, event.Resource)
	writeHashField(h, event.Outcome)
	writeHashField(h, event.IP)
	writeHashField(h, event.UserAgent)
	writeHashField(h, event.OccurredAt.UTC().Format("2006-01-02T15:04:05.000000000Z"))
	writeHashField(h, string(encoded))
	return hex.EncodeToString(h.Sum(nil))
}

func writeHashField(h hash.Hash, value string) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = h.Write(length[:])
	_, _ = h.Write([]byte(value))
}

// hashNodeV1 是历史规则（未转义 "|" 拼接、不含 IP/UA），只用于验证旧行。
func hashNodeV1(prev string, event AuditEvent, details map[string]any) string {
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

// ErrCheckpointSignerMissing 表示没有配置带外密钥，无法签名/校验检查点。
var ErrCheckpointSignerMissing = errors.New("auditchain: checkpoint signer is not configured")
