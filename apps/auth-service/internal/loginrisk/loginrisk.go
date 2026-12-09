// Package loginrisk 把「这次登录要不要追加行为验证码」收成一个深模块。
// 规则是纯规则、可解释；调用方只交出信号，不解释阈值，也不读取 Redis。
// 辅助信号不可用时跳过该信号（不默认放行，也不因此拒绝登录）；核心失败计数
// 由调用方从 lockout 权威读取，读不到直接 503，不经过本模块。
package loginrisk

import (
	"context"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/redis/go-redis/v9"
)

// 规则阈值先作为模块内常量：租户对这些参数无感，开放配置只会造成误配。
const (
	IPFailureThreshold = 10
	SprayThreshold     = 5
	window             = 15 * time.Minute
	factsTTL           = 90 * 24 * time.Hour
	maxFacts           = 5
)

// Signal 是一次评估的输入。UserID 只在密码校验通过后非空。
type Signal struct {
	TenantID   string
	Identifier string
	UserID     string
	IP         string
	UserAgent  string
	Failures   int
	Threshold  int // login.behavior_captcha_after
}

// Verdict 是评估结论。Reasons 记录全部命中规则码，用于审计与观测。
type Verdict struct {
	Challenge bool
	Reasons   []string
}

// Assessor 是唯一 seam。生产实现基于 Redis，测试可用纯规则实现。
// Assess 不返回 error：核心信号（失败次数）由调用方从权威锁读取并已单独
// fail-closed；这里的 Redis 规则都是辅助证据，读取失败记录为 signal_unavailable。
type Assessor interface {
	Assess(ctx context.Context, s Signal) Verdict
	RecordFailure(ctx context.Context, tenantID, ip, identifier string) error
	RecordSuccess(ctx context.Context, tenantID, userID, ip, userAgent string) error
}

type Service struct{ rdb *redis.Client }

func New(rdb *redis.Client) *Service { return &Service{rdb: rdb} }

// Assess 依次评估各规则。辅助信号读取失败时记 signal_unavailable:<name>
// 并继续——它们只是「少了一条证据」，不是「没有风险」。
func (s *Service) Assess(ctx context.Context, sig Signal) Verdict {
	v := Verdict{}
	add := func(reason string) {
		v.Challenge = true
		v.Reasons = append(v.Reasons, reason)
	}
	if sig.Threshold > 0 && sig.Failures >= sig.Threshold {
		add("failed_attempts")
	}
	if sig.IP == "" {
		// 设备事实缺失时全部 Redis 规则跳过；必须可观测，否则反向代理
		// 未透传真实 IP 会让整站风控静默失效。
		v.Reasons = append(v.Reasons, "signal_unavailable:device")
		return v
	}
	if s == nil || s.rdb == nil {
		return v
	}

	ipFailures, err := s.rdb.Get(ctx, ipFailureKey(sig.TenantID, sig.IP)).Int()
	if err != nil && err != redis.Nil {
		v.Reasons = append(v.Reasons, "signal_unavailable:ip_failure_rate")
	} else if err == nil && ipFailures >= IPFailureThreshold {
		add("ip_failure_rate")
	}

	spray, err := s.rdb.SCard(ctx, sprayKey(sig.TenantID, sig.IP)).Result()
	if err != nil && err != redis.Nil {
		v.Reasons = append(v.Reasons, "signal_unavailable:identifier_spray")
	} else if err == nil && int(spray) >= SprayThreshold {
		add("identifier_spray")
	}

	// 依赖账号历史的规则只在密码通过后使用，避免对不存在的标识暴露差异。
	if sig.UserID != "" {
		known, err := s.knownDevices(ctx, sig.TenantID, sig.UserID)
		if err != nil {
			v.Reasons = append(v.Reasons, "signal_unavailable:new_ip_and_device")
		} else if len(known) > 0 {
			current := sig.IP + "|" + onetime.Digest(sig.UserAgent)
			seen := false
			for _, member := range known {
				if member == current {
					seen = true
					break
				}
			}
			if !seen {
				add("new_ip_and_device")
			}
		}
	}
	return v
}

// RecordFailure 累加失败信号。成功登录不清零：窗口自然过期，攻击者无法
// 用一次成功登录洗白计数。
func (s *Service) RecordFailure(ctx context.Context, tenantID, ip, identifier string) error {
	if s == nil || s.rdb == nil || ip == "" {
		return nil
	}
	pipe := s.rdb.Pipeline()
	key := ipFailureKey(tenantID, ip)
	pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, window)
	spray := sprayKey(tenantID, ip)
	pipe.SAdd(ctx, spray, identifier)
	pipe.Expire(ctx, spray, window)
	_, err := pipe.Exec(ctx)
	return err
}

// RecordSuccess 记录最近一次成功登录的 IP 与 UA 摘要。不存明文 UA。
// 设备事实缺失时不写：空 IP 成员会污染历史，让下一次真实登录误判为新设备。
func (s *Service) RecordSuccess(ctx context.Context, tenantID, userID, ip, userAgent string) error {
	if s == nil || s.rdb == nil || userID == "" || ip == "" {
		return nil
	}
	key := factsKey(tenantID, userID)
	member := ip + "|" + onetime.Digest(userAgent)
	pipe := s.rdb.Pipeline()
	pipe.ZAdd(ctx, key, redis.Z{Score: float64(time.Now().UnixMilli()), Member: member})
	pipe.ZRemRangeByRank(ctx, key, 0, -(maxFacts + 1))
	pipe.Expire(ctx, key, factsTTL)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *Service) knownDevices(ctx context.Context, tenantID, userID string) ([]string, error) {
	return s.rdb.ZRevRange(ctx, factsKey(tenantID, userID), 0, maxFacts-1).Result()
}

func ipFailureKey(tenantID, ip string) string {
	return "iam:risk:ipfail:" + tenantID + ":" + ip
}

func sprayKey(tenantID, ip string) string {
	return "iam:risk:ipspray:" + tenantID + ":" + ip
}

func factsKey(tenantID, userID string) string {
	return "iam:loginfacts:" + tenantID + ":" + userID
}

// Noop 用于不接 Redis 的测试装配：只保留核心失败次数规则。
type Noop struct{}

func (Noop) Assess(_ context.Context, s Signal) Verdict {
	v := Verdict{}
	if s.Threshold > 0 && s.Failures >= s.Threshold {
		v.Challenge = true
		v.Reasons = append(v.Reasons, "failed_attempts")
	}
	return v
}
func (Noop) RecordFailure(context.Context, string, string, string) error         { return nil }
func (Noop) RecordSuccess(context.Context, string, string, string, string) error { return nil }

var _ Assessor = (*Service)(nil)
var _ Assessor = Noop{}
