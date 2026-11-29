package lockout

import (
	"context"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// checkAndResetScript 原子读取失败计数与锁定状态；锁到期时整条清除，返回
// {failures, locked_until, expired}。多实例并发下不会再出现「Check 读到过期锁
// → 准备 Clear → 期间另一实例 RecordFailure 写入计数 → Clear 把新计数删掉」的
// 竞态，因为读与清在同一条 Lua 里完成。
var checkAndResetScript = redis.NewScript(`
local k = KEYS[1]
local now = tonumber(ARGV[1])
local failures = tonumber(redis.call('HGET', k, 'failures') or '0')
local lockTil = tonumber(redis.call('HGET', k, 'locked_until') or '0')
if lockTil > 0 and lockTil <= now then
  redis.call('DEL', k)
  return {0, 0, 1}
end
return {failures, lockTil, 0}
`)

// recordAndLockScript 原子完成一次失败记录：过期归零 → failures+1 →
// 达阈值则按 policy 计算锁定时长并写入 locked_until，刷新 TTL。
// 返回 {failures, locked_until}（未锁定为 0）。backoff 规则与 lockout.lockUntil
// 一致：round = (failures-max)/max+1，duration = base*factor^(round-1)，封顶 maxLock。
// 时间用 Redis TIME，避免多实例时钟漂移。
var recordAndLockScript = redis.NewScript(`
local k = KEYS[1]
local maxFailures = tonumber(ARGV[1])
local baseSec = tonumber(ARGV[2])
local factor = tonumber(ARGV[3])
local maxLockSec = tonumber(ARGV[4])
local ttl = tonumber(ARGV[5])
local nowPairs = redis.call('TIME')
local now = tonumber(nowPairs[1])
local failures = tonumber(redis.call('HGET', k, 'failures') or '0')
local lockTil = tonumber(redis.call('HGET', k, 'locked_until') or '0')
if lockTil > 0 and lockTil <= now then
  failures = 0
end
failures = failures + 1
local lockedUntil = 0
if maxFailures > 0 and failures >= maxFailures then
  local round = math.floor((failures - maxFailures) / maxFailures) + 1
  local duration = baseSec
  local i = 1
  while i < round and factor > 1 do
    duration = duration * factor
    if maxLockSec > 0 and duration > maxLockSec then
      duration = maxLockSec
      break
    end
    i = i + 1
  end
  if maxLockSec > 0 and duration > maxLockSec then duration = maxLockSec end
  lockedUntil = now + duration
  redis.call('HSET', k, 'locked_until', lockedUntil)
else
  redis.call('HDEL', k, 'locked_until')
end
redis.call('HSET', k, 'failures', failures)
redis.call('EXPIRE', k, ttl)
return {failures, lockedUntil}
`)

// RedisStore 用 Redis Hash 存储失败计数与锁定状态，支持多实例共享。
// key: iam:lockout:{key}，字段 failures / locked_until（Unix 秒）。
type RedisStore struct {
	rdb *redis.Client
	ttl time.Duration // 状态保留时长（应 ≥ 最大锁定时长）
}

func NewRedisStore(rdb *redis.Client, ttl time.Duration) *RedisStore {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &RedisStore{rdb: rdb, ttl: ttl}
}

func keyPrefix(key string) string { return "iam:lockout:" + key }

func (s *RedisStore) Get(ctx context.Context, key string) (Status, error) {
	k := keyPrefix(key)
	vals, err := s.rdb.HMGet(ctx, k, "failures", "locked_until").Result()
	if err != nil {
		return Status{}, err
	}
	var st Status
	if vals[0] != nil {
		if n, e := strconv.Atoi(vals[0].(string)); e == nil {
			st.Failures = n
		}
	}
	if vals[1] != nil {
		if ts, e := strconv.ParseInt(vals[1].(string), 10, 64); e == nil {
			u := time.Unix(ts, 0)
			st.LockedUntil = &u
		}
	}
	return st, nil
}

func (s *RedisStore) RecordFailure(ctx context.Context, key string, until time.Time) (int, error) {
	k := keyPrefix(key)
	pipe := s.rdb.TxPipeline()
	pipe.HIncrBy(ctx, k, "failures", 1)
	if !until.IsZero() {
		pipe.HSet(ctx, k, "locked_until", until.Unix())
	}
	pipe.Expire(ctx, k, s.ttl)
	_, err := pipe.Exec(ctx)
	if err != nil {
		return 0, err
	}
	val, err := s.rdb.HGet(ctx, k, "failures").Int()
	return val, err
}

func (s *RedisStore) Clear(ctx context.Context, key string) error {
	return s.rdb.Del(ctx, keyPrefix(key)).Err()
}

// CheckAndReset 原子读取并在锁到期时清零（见 checkAndResetScript）。
func (s *RedisStore) CheckAndReset(ctx context.Context, key string, now time.Time) (Status, error) {
	res, err := checkAndResetScript.Run(ctx, s.rdb, []string{keyPrefix(key)}, now.Unix()).Slice()
	if err != nil {
		return Status{}, err
	}
	var st Status
	if len(res) >= 3 {
		st.Failures, _ = strconv.Atoi(toString(res[0]))
		if ts, e := strconv.ParseInt(toString(res[1]), 10, 64); e == nil && ts > 0 {
			u := time.Unix(ts, 0)
			st.LockedUntil = &u
		}
	}
	return st, nil
}

// RecordAndLock 原子完成失败计数与锁定（见 recordAndLockScript）。
// now 参数保留以满足 AtomicStore 统一签名；脚本内部用 Redis TIME 取权威时间，
// 避免多实例时钟漂移，故此处不使用该参数。
func (s *RedisStore) RecordAndLock(ctx context.Context, key string, policy Policy, now time.Time) (int, *time.Time, error) {
	_ = now
	res, err := recordAndLockScript.Run(ctx, s.rdb, []string{keyPrefix(key)},
		policy.MaxFailures,
		int64(policy.LockDuration/time.Second),
		policy.BackoffFactor,
		int64(policy.MaxLock/time.Second),
		int64(s.ttl/time.Second),
	).Slice()
	if err != nil {
		return 0, nil, err
	}
	failures, _ := strconv.Atoi(toString(res[0]))
	var until *time.Time
	if len(res) >= 2 {
		if ts, e := strconv.ParseInt(toString(res[1]), 10, 64); e == nil && ts > 0 {
			u := time.Unix(ts, 0)
			until = &u
		}
	}
	return failures, until, nil
}

func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	default:
		return ""
	}
}

var _ Store = (*RedisStore)(nil)
var _ AtomicStore = (*RedisStore)(nil)
