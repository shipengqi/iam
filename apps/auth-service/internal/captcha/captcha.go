// Package captcha 实现验证码：挑战签发、按记录固化的 kind 校验与一次性消费收在一个 module。
// Store 抽象存储（生产 Redis，测试内存），生成器是 module 内部实现，不是调用方接口。
package captcha

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
)

const DefaultTTL = 5 * time.Minute

// record 是存储里的完整挑战：kind 在签发时固化，校验只能按它分派。
type record struct {
	Kind   Kind   `json:"kind"`
	Answer string `json:"answer"`
}

// Store 抽象验证码存储（生产用 Redis，测试用内存）。
type Store interface {
	// Save 原子写入挑战答案与种类。
	Save(ctx context.Context, id string, kind Kind, answer string, ttl time.Duration) error
	// Take 原子取回并消费挑战。不存在返回 ("", "", nil)，存储故障返回 503。
	Take(ctx context.Context, id string) (Kind, string, error)
}

// captchaKey 是所有后端统一的验证码 key（不含租户，id 本身已全局唯一）。
func captchaKey(id string) string { return "iam:captcha:" + id }

// captchaPolicy 声明本 adapter 的领域策略：验证码缺失是良性结果（false,nil），
// 存储故障只能是 503。四态到语义的对应由 onetime 唯一决定。
var captchaPolicy = onetime.Policy{
	Message: "captcha store temporarily unavailable",
}

// sharedStore 承载两个消费点的公共 onetime 消费逻辑：
// NotFound 是「没有验证码」的领域结果（false,nil / "",nil），
// Conflict/Unavailable 是必须上抛的 503，绝不再与「不存在」同码。
type sharedStore struct{ cred onetime.Credential }

// NewStore 是规范构造函数，可注入任意 Credential。
func NewStore(cred onetime.Credential) Store { return &sharedStore{cred: cred} }

// NewRedisStore 是生产便捷构造。
func NewRedisStore(rdb *redis.Client) Store {
	return NewStore(onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts))
}

// NewMemoryStore 构造基于 MemoryBackend 的测试 store。
func NewMemoryStore() Store {
	return NewStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
}

func (s *sharedStore) Save(ctx context.Context, id string, kind Kind, answer string, ttl time.Duration) error {
	if s == nil || s.cred == nil {
		return errors.New("captcha: store not configured")
	}
	if id == "" || answer == "" || kind == "" {
		return errors.New("captcha: empty id/kind/answer")
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	raw, err := json.Marshal(record{Kind: kind, Answer: answer})
	if err != nil {
		return err
	}
	return s.cred.Issue(ctx, captchaKey(id), string(raw), ttl)
}

func (s *sharedStore) Take(ctx context.Context, id string) (Kind, string, error) {
	if s == nil || s.cred == nil {
		return "", "", captchaUnavailable("store not configured")
	}
	var stored string
	r := s.cred.Take(ctx, captchaKey(id), &stored)
	if err := r.Resolve(captchaPolicy); err != nil {
		return "", "", err
	}
	if !r.OK() {
		return "", "", nil // 无验证码：由 Gate 统一映射为 CAPTCHA_INVALID
	}
	var rec record
	if err := json.Unmarshal([]byte(stored), &rec); err != nil || rec.Kind == "" || rec.Answer == "" {
		return "", "", invalidCaptcha()
	}
	return rec.Kind, rec.Answer, nil
}

// captchaUnavailable 只用于「adapter 自身未配置」这类入口守卫，不参与四态判定。
func captchaUnavailable(reason string) error {
	return response.NewAPIError(response.CodeStateUnavailable,
		"captcha store temporarily unavailable", map[string]any{"reason": reason})
}

// storeError 把任意存储异常归一为 503；adapter 已经分类的 APIError 原样保留。
func storeError(err error) error {
	var apiErr *response.APIError
	if errors.As(err, &apiErr) {
		return err
	}
	return response.NewAPIError(response.CodeStateUnavailable, "captcha store temporarily unavailable", nil)
}
