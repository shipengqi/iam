// Package onetime 把一次性凭据的原子消费、过期、冲突重试与失败分类收进一个深模块。
//
// 调用方只看见 Issue / Take 两个方法与 Result.Resolve 这一个消费入口；后端原子性、
// TTL、JSON 编解码、重试上限、「四态→领域语义」的唯一实现全部在模块内部。
package onetime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

// DefaultMaxAttempts 是冲突重试的默认最大次数（含首次尝试）。
const DefaultMaxAttempts = 3

// Outcome 是一次性消费的完整结果分类。
//
// 四态不可混淆是本包存在的核心理由：调用方 switch 覆盖全部四态后，结构上
// 不可能把「并发冲突重试耗尽」当成「码不存在」（MFA 恢复码历史 bug 的根因）。
type Outcome uint8

const (
	// OutcomeConsumed 表示原子消费成功，out 已填充；Err 恒为 nil。
	OutcomeConsumed Outcome = iota + 1
	// OutcomeNotFound 表示不存在 / 已过期 / 已被其它实例消费；Err 恒为 nil。
	OutcomeNotFound
	// OutcomeConflict 表示并发冲突重试耗尽；Err 恒非 nil，严禁当作 NotFound。
	OutcomeConflict
	// OutcomeUnavailable 表示存储不可用或数据损坏；Err 恒非 nil，fail-closed。
	OutcomeUnavailable
)

// String 返回稳定的可读名称，供日志与错误详情使用。
func (o Outcome) String() string {
	switch o {
	case OutcomeConsumed:
		return "Consumed"
	case OutcomeNotFound:
		return "NotFound"
	case OutcomeConflict:
		return "Conflict"
	case OutcomeUnavailable:
		return "Unavailable"
	default:
		return fmt.Sprintf("Unknown(%d)", uint8(o))
	}
}

// Result 是 Take 的唯一返回类型。
// Outcome==Consumed/NotFound 时 Err 恒为 nil；Conflict/Unavailable 时 Err 恒非 nil。
type Result struct {
	Outcome Outcome
	Err     error
}

// OK 报告是否成功消费（out 已被填充）。
func (r Result) OK() bool { return r.Outcome == OutcomeConsumed }

// String 返回结果的可读描述。
func (r Result) String() string {
	if r.Err == nil {
		return r.Outcome.String()
	}
	return fmt.Sprintf("%s(%v)", r.Outcome.String(), r.Err)
}

// Policy 是 adapter 唯一需要声明的「领域策略」：不存在对应哪个哨兵错误、
// 系统不可用用什么文案与静态诊断字段。
//
// 它刻意不包含「哪个 Outcome 对应哪种语义」——那个判断只有一份，在 Resolve 里。
type Policy struct {
	// NotFound 是 OutcomeNotFound 要映射到的领域哨兵（如 ErrCodeNotFound）。
	// 为 nil 表示「不存在」是良性结果（如验证码校验失败 → false,nil），
	// 调用方随后用 Result.OK() 区分是否真的消费到了值。
	NotFound error
	// Message 是 Conflict/Unavailable 的 503 文案，各 adapter 保持既有措辞。
	Message string
	// Details 是附加的静态诊断字段（如 {"kind": "auth_code"}），可为 nil。
	Details map[string]any
}

// Resolve 是 Result 唯一被允许的消费入口，把四态翻译成调用方语义：
//
//	OutcomeConsumed                 -> nil（out 已填充）
//	OutcomeNotFound                 -> p.NotFound（可为 nil，表示良性）
//	OutcomeConflict/Unavailable     -> 精确 *response.APIError(503, STATE_UNAVAILABLE)
//	其它（结构上不可达）            -> 同上一行（fail-closed）
//
// 结构性保证：系统错误分支从不读取 p.NotFound，因此无论 adapter 如何声明
// Policy，都无法把「冲突重试耗尽」或「存储故障」降级成「码不存在」——
// MFA 恢复码历史上正是这样把 503 伪装成 false,nil 的。
func (r Result) Resolve(p Policy) error {
	if r.OK() {
		return nil
	}
	if r.Outcome == OutcomeNotFound {
		return p.NotFound
	}
	details := map[string]any{"outcome": r.Outcome.String()}
	// reason 只能是稳定的分类值：底层错误的 Error() 可能带 DSN/口令/内网地址，
	// 一旦进入 details 就会随 503 响应原文外泄。Err 仍保留在 Result 中供日志诊断。
	if r.Outcome == OutcomeConflict {
		details["reason"] = "conflict_exhausted"
	} else {
		details["reason"] = "backend_unavailable"
	}
	for k, v := range p.Details {
		if _, exists := details[k]; !exists {
			details[k] = v
		}
	}
	return response.NewAPIError(response.CodeStateUnavailable, p.Message, details)
}

// Credential 是一次性凭据模块的唯一外部 seam。
//
// 契约（由 contracttest.RunCredentialContract 守护）：
//  1. Issue 写入 value（JSON 编码）、由后端负责 TTL 过期；key 不得为空，ttl<=0 视为配置错误。
//  2. Take 原子地「取回并删除」，无论成功失败都不留可重放副本；out 为任意可 JSON 反序列化的指针。
//  3. 调用方唯一允许的消费入口是 Result.Resolve(policy)：NotFound 变成
//     policy 声明的领域哨兵（或良性 nil），Conflict/Unavailable 恒为 503。
//     调用方不得自行 switch Outcome，更不得把系统错误降级为「不存在」。
//  4. 调用方不得自行拼 Redis key、不得自行解锁/重试/判过期——那些全在 module/backend 内。
type Credential interface {
	Issue(ctx context.Context, key string, value any, ttl time.Duration) error
	Take(ctx context.Context, key string, out any) Result
	// Delete 无条件删除（不存在也返回 nil）。仅用于「已完成并交付」的收尾：
	// 调用方不得用它替代 Take 的单次消费语义。
	Delete(ctx context.Context, key string) error
}

// Inspector reads metadata without consuming it. Inspection does not establish
// single use: callers must commit via Take, or an application-owned durable
// receipt in the same transaction as the protected mutation (account recovery).
type Inspector interface {
	Inspect(context.Context, string, any) Result
}

func (s *service) Inspect(ctx context.Context, key string, out any) Result {
	if s == nil || s.backend == nil || key == "" || out == nil {
		return Result{Outcome: OutcomeUnavailable, Err: errors.New("onetime: invalid inspection")}
	}
	getter, ok := s.backend.(interface {
		Get(context.Context, string) ([]byte, bool, error)
	})
	if !ok {
		return Result{Outcome: OutcomeUnavailable, Err: errors.New("onetime: inspection unavailable")}
	}
	raw, found, err := getter.Get(ctx, key)
	if err != nil {
		return Result{Outcome: OutcomeUnavailable, Err: err}
	}
	if !found {
		return Result{Outcome: OutcomeNotFound}
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return Result{Outcome: OutcomeUnavailable, Err: err}
	}
	return Result{Outcome: OutcomeConsumed}
}

// service 是 Credential 的生产实现。
type service struct {
	backend     Backend
	maxAttempts int
}

// New 构造生产实现。maxAttempts<=0 时使用 DefaultMaxAttempts；
// 仅对 Backend 返回 ErrTransientConflict 的错误重试，耗尽后返回 OutcomeConflict。
func New(b Backend, maxAttempts int) Credential {
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxAttempts
	}
	return &service{backend: b, maxAttempts: maxAttempts}
}

// Issue 校验参数、统一 JSON 编码后交给后端写入并设置 TTL。
func (s *service) Issue(ctx context.Context, key string, value any, ttl time.Duration) error {
	if s == nil || s.backend == nil {
		return errors.New("onetime: backend not configured")
	}
	if key == "" {
		return errors.New("onetime: empty key")
	}
	if ttl <= 0 {
		return errors.New("onetime: non-positive ttl")
	}
	buf, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("onetime: encode value: %w", err)
	}
	if err := s.backend.Set(ctx, key, buf, ttl); err != nil {
		return fmt.Errorf("onetime: backend set: %w", err)
	}
	return nil
}

// Take 原子消费并把结果归一化为四态；只有瞬时冲突会重试，重试耗尽得到 Conflict。
func (s *service) Take(ctx context.Context, key string, out any) Result {
	if s == nil || s.backend == nil {
		return Result{Outcome: OutcomeUnavailable, Err: errors.New("onetime: backend not configured")}
	}
	if key == "" {
		return Result{Outcome: OutcomeUnavailable, Err: errors.New("onetime: empty key")}
	}
	if out == nil {
		return Result{Outcome: OutcomeUnavailable, Err: errors.New("onetime: nil out pointer")}
	}
	for attempt := 0; attempt < s.maxAttempts; attempt++ {
		raw, found, err := s.backend.GetDel(ctx, key)
		if err != nil {
			if errors.Is(err, ErrTransientConflict) {
				continue
			}
			return Result{Outcome: OutcomeUnavailable, Err: fmt.Errorf("onetime: backend getdel: %w", err)}
		}
		if !found {
			return Result{Outcome: OutcomeNotFound}
		}
		if err := json.Unmarshal(raw, out); err != nil {
			return Result{Outcome: OutcomeUnavailable, Err: fmt.Errorf("onetime: decode value: %w", err)}
		}
		return Result{Outcome: OutcomeConsumed}
	}
	// 冲突重试耗尽：结构性保证——绝不返回 NotFound。
	return Result{
		Outcome: OutcomeConflict,
		Err:     fmt.Errorf("onetime: conflict exhausted after %d attempts", s.maxAttempts),
	}
}

// Digest 返回统一 SHA-256 hex 摘要，供需要「明文不入 key」的领域使用（如 MFA 恢复码）。
func Digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// Delete 无条件删除 key。已不存在视为成功：它的用途是收尾，不是判定存在性。
func (s *service) Delete(ctx context.Context, key string) error {
	if s == nil || s.backend == nil {
		return errors.New("onetime: backend not configured")
	}
	if key == "" {
		return errors.New("onetime: empty key")
	}
	return s.backend.Del(ctx, key)
}

var _ Credential = (*service)(nil)
