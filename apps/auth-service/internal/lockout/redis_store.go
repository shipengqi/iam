package lockout

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// loadSource 原子读取状态与后端权威时间。Lua 只搬运字段，不解释策略。
// 时间拆成秒/微秒返回，避免大整数在 Lua number 中丢失精度。
const loadSource = `
local k = KEYS[1]
local t = redis.call('TIME')
local f = tonumber(redis.call('HGET', k, 'failures') or '0')
local s = tonumber(redis.call('HGET', k, 'until_sec') or '0')
local u = tonumber(redis.call('HGET', k, 'until_usec') or '0')
local tok = redis.call('HGET', k, 'token') or ''
return {f, s, u, tok, tonumber(t[1]), tonumber(t[2])}
`

// compareAndSwapSource 只在 token 未变时写入调用方算好的状态。
// 脚本里没有退避公式、没有时间比较、没有策略判断：规则只在 Go 的
// Service 中实现一次，Redis adapter 负责原子性与共享存储。
const compareAndSwapSource = `
local k = KEYS[1]
if (redis.call('HGET', k, 'token') or '') ~= ARGV[1] then return 0 end
redis.call('HSET', k, 'failures', ARGV[2])
redis.call('HSET', k, 'until_sec', ARGV[3])
redis.call('HSET', k, 'until_usec', ARGV[4])
redis.call('HSET', k, 'token', ARGV[5])
redis.call('PEXPIREAT', k, ARGV[6])
return 1
`

var (
	loadScript           = redis.NewScript(loadSource)
	compareAndSwapScript = redis.NewScript(compareAndSwapSource)
)

var errMalformedState = errors.New("malformed lockout state")

// RedisBackend 用 Redis Hash 作共享状态，向 Service 提供 load/CAS/Clear。
// key: iam:lockout:{key}，字段 failures / until_sec / until_usec / token。
type RedisBackend struct {
	rdb *redis.Client
}

func NewRedisBackend(rdb *redis.Client) *RedisBackend {
	return &RedisBackend{rdb: rdb}
}

func keyPrefix(key string) string { return "iam:lockout:" + key }

func (b *RedisBackend) Load(ctx context.Context, key string) (State, time.Time, error) {
	res, err := loadScript.Run(ctx, b.rdb, []string{keyPrefix(key)}).Slice()
	if err != nil {
		return State{}, time.Time{}, err
	}
	if len(res) < 6 {
		return State{}, time.Time{}, errMalformedState
	}
	failures, _ := strconv.Atoi(toString(res[0]))
	untilSec, _ := strconv.ParseInt(toString(res[1]), 10, 64)
	untilUSec, _ := strconv.ParseInt(toString(res[2]), 10, 64)
	nowSec, err := strconv.ParseInt(toString(res[4]), 10, 64)
	if err != nil {
		return State{}, time.Time{}, errMalformedState
	}
	nowUSec, err := strconv.ParseInt(toString(res[5]), 10, 64)
	if err != nil {
		return State{}, time.Time{}, errMalformedState
	}
	st := State{Failures: failures, Token: toString(res[3])}
	if untilSec > 0 || untilUSec > 0 {
		st.LockedUntil = time.Unix(untilSec, untilUSec*int64(time.Microsecond)).UTC()
	}
	now := time.Unix(nowSec, nowUSec*int64(time.Microsecond)).UTC()
	return st, now, nil
}

func (b *RedisBackend) CompareAndSwap(ctx context.Context, key, expectedToken string, next State, expiresAt time.Time) (bool, error) {
	var untilSec, untilUSec int64
	if !next.LockedUntil.IsZero() {
		untilSec = next.LockedUntil.Unix()
		untilUSec = int64(next.LockedUntil.Nanosecond() / int(time.Microsecond))
	}
	changed, err := compareAndSwapScript.Run(ctx, b.rdb, []string{keyPrefix(key)},
		expectedToken, next.Failures, untilSec, untilUSec, next.Token, expiresAt.UnixMilli()).Int()
	if err != nil {
		return false, err
	}
	return changed == 1, nil
}

func (b *RedisBackend) Clear(ctx context.Context, key string) error {
	return b.rdb.Del(ctx, keyPrefix(key)).Err()
}

func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case int64:
		return strconv.FormatInt(x, 10)
	default:
		return ""
	}
}

var _ Backend = (*RedisBackend)(nil)
