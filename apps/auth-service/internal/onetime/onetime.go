// Package onetime 把一次性凭据的原子消费、过期、冲突重试与失败分类收进一个深模块。
//
// 调用方只看见 Issue / Take 两个方法与四态 Result；后端原子性、TTL、JSON 编解码、
// 重试上限与「冲突耗尽绝不可伪装成不存在」的结构性保证全部在模块内部。
package onetime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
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

// OK 报告是否成功消费。
func (r Result) OK() bool { return r.Outcome == OutcomeConsumed }

// MustRetry 报告是否是可重试的系统错误（当前仅 Conflict）。
func (r Result) MustRetry() bool { return r.Outcome == OutcomeConflict }

// String 返回结果的可读描述。
func (r Result) String() string {
	if r.Err == nil {
		return r.Outcome.String()
	}
	return fmt.Sprintf("%s(%v)", r.Outcome.String(), r.Err)
}

// Credential 是一次性凭据模块的唯一外部 seam。
//
// 契约（由 RunCredentialContract 守护）：
//  1. Issue 写入 value（JSON 编码）、由后端负责 TTL 过期；key 不得为空，ttl<=0 视为配置错误。
//  2. Take 原子地「取回并删除」，无论成功失败都不留可重放副本；out 为任意可 JSON 反序列化的指针。
//  3. 调用方只 switch r.Outcome：NotFound 是业务错误；Conflict/Unavailable 是可重试 503，绝不可降级。
//  4. 调用方不得自行拼 Redis key、不得自行解锁/重试/判过期——那些全在 module/backend 内。
type Credential interface {
	Issue(ctx context.Context, key string, value any, ttl time.Duration) error
	Take(ctx context.Context, key string, out any) Result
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

var _ Credential = (*service)(nil)
