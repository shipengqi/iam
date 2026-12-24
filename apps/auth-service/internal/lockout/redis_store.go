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
local c = tonumber(redis.call('HGET', k, 'lock_count') or '0')
local s = tonumber(redis.call('HGET', k, 'until_sec') or '0')
local u = tonumber(redis.call('HGET', k, 'until_usec') or '0')
local tok = redis.call('HGET', k, 'token') or ''
return {f, c, s, u, tok, tonumber(t[1]), tonumber(t[2])}
`

// loadManySource 一次往返读回整批 key：脚本内只取一次权威时间，
// 再逐 key 搬运字段。逐 key 调用 loadSource 会把批量读退化成 N 次 RTT，
// 这正是管理面 GetUserLockouts 的瓶颈。脚本依旧不解释策略。
const loadManySource = `
local t = redis.call('TIME')
local out = {tonumber(t[1]), tonumber(t[2])}
for i = 1, #KEYS do
  local k = KEYS[i]
  out[#out + 1] = tonumber(redis.call('HGET', k, 'failures') or '0')
  out[#out + 1] = tonumber(redis.call('HGET', k, 'lock_count') or '0')
  out[#out + 1] = tonumber(redis.call('HGET', k, 'until_sec') or '0')
  out[#out + 1] = tonumber(redis.call('HGET', k, 'until_usec') or '0')
  out[#out + 1] = redis.call('HGET', k, 'token') or ''
end
return out
`

// compareAndSwapSource 只在 token 未变时写入调用方算好的状态。
// 脚本里没有退避公式、没有时间比较、没有策略判断：规则只在 Go 的
// Service 中实现一次，Redis adapter 负责原子性与共享存储。
const compareAndSwapSource = `
local k = KEYS[1]
if (redis.call('HGET', k, 'token') or '') ~= ARGV[1] then return 0 end
redis.call('HSET', k, 'failures', ARGV[2])
redis.call('HSET', k, 'lock_count', ARGV[3])
redis.call('HSET', k, 'until_sec', ARGV[4])
redis.call('HSET', k, 'until_usec', ARGV[5])
redis.call('HSET', k, 'token', ARGV[6])
redis.call('PEXPIREAT', k, ARGV[7])
return 1
`

var (
	loadScript           = redis.NewScript(loadSource)
	loadManyScript       = redis.NewScript(loadManySource)
	compareAndSwapScript = redis.NewScript(compareAndSwapSource)
)

// loadBatchSize 限制单次脚本携带的 key 数量。管理面一次最多 200 个用户、
// 每人至多 4 个 key；分片让单次脚本的阻塞时间有上界，而不是把 800 个 key
// 塞进一次调用。分片数远小于 key 数，仍是一次往返量级。
const loadBatchSize = 256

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
	if len(res) < 7 {
		return State{}, time.Time{}, errMalformedState
	}
	st, err := parseState(res[:5])
	if err != nil {
		return State{}, time.Time{}, err
	}
	now, err := parseRedisTime(res[5], res[6])
	if err != nil {
		return State{}, time.Time{}, err
	}
	return st, now, nil
}

// LoadMany 按 loadBatchSize 分片批量读状态；每片一次往返、一个权威时间。
func (b *RedisBackend) LoadMany(ctx context.Context, keys []string) ([]State, time.Time, error) {
	states := make([]State, len(keys))
	if len(keys) == 0 {
		return states, time.Time{}, nil
	}
	var now time.Time
	for start := 0; start < len(keys); start += loadBatchSize {
		end := start + loadBatchSize
		if end > len(keys) {
			end = len(keys)
		}
		chunk := keys[start:end]
		redisKeys := make([]string, len(chunk))
		for i, key := range chunk {
			redisKeys[i] = keyPrefix(key)
		}
		res, err := loadManyScript.Run(ctx, b.rdb, redisKeys).Slice()
		if err != nil {
			return nil, time.Time{}, err
		}
		if len(res) < 2+5*len(chunk) {
			return nil, time.Time{}, errMalformedState
		}
		chunkNow, err := parseRedisTime(res[0], res[1])
		if err != nil {
			return nil, time.Time{}, err
		}
		now = chunkNow
		for i := range chunk {
			st, err := parseState(res[2+5*i : 2+5*i+5])
			if err != nil {
				return nil, time.Time{}, err
			}
			states[start+i] = st
		}
	}
	return states, now, nil
}

// parseState 只搬运 Lua 返回的五个字段，不解释策略。
func parseState(res []any) (State, error) {
	failures, _ := strconv.Atoi(toString(res[0]))
	rounds, _ := strconv.Atoi(toString(res[1]))
	untilSec, _ := strconv.ParseInt(toString(res[2]), 10, 64)
	untilUSec, _ := strconv.ParseInt(toString(res[3]), 10, 64)
	st := State{Failures: failures, Rounds: rounds, Token: toString(res[4])}
	if untilSec > 0 || untilUSec > 0 {
		st.LockedUntil = time.Unix(untilSec, untilUSec*int64(time.Microsecond)).UTC()
	}
	return st, nil
}

// parseRedisTime 把 TIME 的秒/微秒拆解还原成后端权威时间。
func parseRedisTime(sec, usec any) (time.Time, error) {
	nowSec, err := strconv.ParseInt(toString(sec), 10, 64)
	if err != nil {
		return time.Time{}, errMalformedState
	}
	nowUSec, err := strconv.ParseInt(toString(usec), 10, 64)
	if err != nil {
		return time.Time{}, errMalformedState
	}
	return time.Unix(nowSec, nowUSec*int64(time.Microsecond)).UTC(), nil
}

func (b *RedisBackend) CompareAndSwap(ctx context.Context, key, expectedToken string, next State, expiresAt time.Time) (bool, error) {
	var untilSec, untilUSec int64
	if !next.LockedUntil.IsZero() {
		untilSec = next.LockedUntil.Unix()
		untilUSec = int64(next.LockedUntil.Nanosecond() / int(time.Microsecond))
	}
	changed, err := compareAndSwapScript.Run(ctx, b.rdb, []string{keyPrefix(key)},
		expectedToken, next.Failures, next.Rounds, untilSec, untilUSec, next.Token, expiresAt.UnixMilli()).Int()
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
