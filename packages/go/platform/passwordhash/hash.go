// Package passwordhash 是密码与客户端密钥哈希的唯一真相源。
//
// 它把「预哈希 + bcrypt」或 Argon2id 封装在模块内部：调用方只传明文，不再
// 感知 bcrypt 的 72 字节输入上限、Argon2id 参数或编码格式。算法与参数从
// 部署配置读取，哈希串自带版本/参数，校验与是否需要升级都由本模块判定。
//
// 存储格式：
//
//	$iam-sha256$<bcrypt of hex(sha256(password))>          // SHA-256 预哈希 + bcrypt
//	$iam-argon2id$m=65536,t=3,p=4,l=32$<salt>$<hash>       // Argon2id，参数自描述
//	$2a$12$...                                             // 历史原始 bcrypt，仍可校验
//
// 历史分支的唯一职责是让用户下次登录时升级到当前格式，不是长期兼容层。
package passwordhash

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

// 部署契约登记的环境变量。Default 只通过 FromEnv 读取一次，避免运行期漂移。
const (
	EnvAlgorithm           = "PASSWORD_HASH_ALGORITHM"
	EnvBcryptCost          = "PASSWORD_HASH_BCRYPT_COST"
	EnvArgon2MemoryKiB     = "PASSWORD_HASH_ARGON2_MEMORY_KIB"
	EnvArgon2Time          = "PASSWORD_HASH_ARGON2_TIME"
	EnvArgon2Threads       = "PASSWORD_HASH_ARGON2_THREADS"
	DefaultArgon2MemoryKiB = 64 * 1024
	DefaultArgon2Time      = 3
	DefaultArgon2Threads   = 4
)

// DefaultCost 是规范要求的最低 bcrypt 强度，保留给既有调用方读取。
const DefaultCost = 12

// Prefix 标识 bcrypt 预哈希格式。Argon2id 使用独立前缀，避免格式混淆。
const Prefix = "$iam-sha256$"

// Argon2Prefix 标识 Argon2id 格式。
const Argon2Prefix = "$iam-argon2id$"

// 支持的算法名。
const (
	AlgorithmBcrypt   = "bcrypt"
	AlgorithmArgon2id = "argon2id"
)

// Argon2Params 是 Argon2id 的全部可调参数。
type Argon2Params struct {
	MemoryKiB  uint32
	Time       uint32
	Threads    uint8
	KeyLength  uint32
	SaltLength int
}

// Config 是构造 Hasher 的完整配置。零值字段由 DefaultConfig 补齐。
type Config struct {
	Algorithm  string
	BcryptCost int
	Argon2     Argon2Params
}

// DefaultConfig 返回当前安全基线：SHA-256 预哈希 + bcrypt cost 12。
// Argon2id 通过部署配置显式切换，切换后新哈希使用该算法，旧哈希仍可校验。
func DefaultConfig() Config {
	return Config{
		Algorithm:  AlgorithmBcrypt,
		BcryptCost: DefaultCost,
		Argon2: Argon2Params{
			MemoryKiB:  DefaultArgon2MemoryKiB,
			Time:       DefaultArgon2Time,
			Threads:    DefaultArgon2Threads,
			KeyLength:  32,
			SaltLength: 16,
		},
	}
}

// Argon2 参数的合法范围。上限用于约束启动配置与校验存量哈希时的资源消耗，
// 避免畸形哈希触发内存分配或 CPU 拒绝服务。
const (
	minArgon2MemoryKiB = 8 * 1024
	maxArgon2MemoryKiB = 1024 * 1024 // 1 GiB
	minArgon2Time      = 1
	maxArgon2Time      = 64
	minArgon2Threads   = 1
	maxArgon2Threads   = 255
	minArgon2KeyLength = 16
	maxArgon2KeyLength = 128
	minArgon2SaltLen   = 8
	maxArgon2SaltLen   = 64
)

// FromEnv 读取部署配置。非法值在启动期报错，不做静默回落。
func FromEnv() (Config, error) {
	cfg := DefaultConfig()
	if raw := strings.TrimSpace(os.Getenv(EnvAlgorithm)); raw != "" {
		cfg.Algorithm = strings.ToLower(raw)
	}
	parsed, err := envIntRange(EnvBcryptCost, cfg.BcryptCost, bcrypt.MinCost, bcrypt.MaxCost)
	if err != nil {
		return Config{}, err
	}
	cfg.BcryptCost = parsed
	memory, err := envIntRange(EnvArgon2MemoryKiB, int(cfg.Argon2.MemoryKiB), minArgon2MemoryKiB, maxArgon2MemoryKiB)
	if err != nil {
		return Config{}, err
	}
	cfg.Argon2.MemoryKiB = uint32(memory)
	timeCost, err := envIntRange(EnvArgon2Time, int(cfg.Argon2.Time), minArgon2Time, maxArgon2Time)
	if err != nil {
		return Config{}, err
	}
	cfg.Argon2.Time = uint32(timeCost)
	threads, err := envIntRange(EnvArgon2Threads, int(cfg.Argon2.Threads), minArgon2Threads, maxArgon2Threads)
	if err != nil {
		return Config{}, err
	}
	cfg.Argon2.Threads = uint8(threads)
	return cfg, nil
}

func envInt(name string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("passwordhash: invalid %s: %w", name, err)
	}
	return value, nil
}

// envIntRange 在类型转换前校验有符号范围，防止负值或超界值回绕成巨大的无符号参数。
func envIntRange(name string, fallback, min, max int) (int, error) {
	value, err := envInt(name, fallback)
	if err != nil {
		return 0, err
	}
	if value < min || value > max {
		return 0, fmt.Errorf("passwordhash: %s=%d out of range [%d,%d]", name, value, min, max)
	}
	return value, nil
}

// validateArgon2Params 统一校验配置与解析出的哈希参数，含上下界与盐长度。
func validateArgon2Params(p Argon2Params, saltLen int) error {
	if p.MemoryKiB < minArgon2MemoryKiB || p.MemoryKiB > maxArgon2MemoryKiB ||
		p.Time < minArgon2Time || p.Time > maxArgon2Time ||
		p.Threads < minArgon2Threads || p.Threads > maxArgon2Threads ||
		p.KeyLength < minArgon2KeyLength || p.KeyLength > maxArgon2KeyLength ||
		saltLen < minArgon2SaltLen || saltLen > maxArgon2SaltLen {
		return fmt.Errorf("passwordhash: invalid argon2id parameters: %+v salt_len=%d", p, saltLen)
	}
	return nil
}

// Hasher 提供密码哈希与校验。零值不可用，必须通过 New 或 NewWithConfig 构造。
type Hasher struct {
	algorithm string
	cost      int
	argon     Argon2Params
}

// New 构造指定 bcrypt 强度的 Hasher，保留给只需要 bcrypt 的调用方。
func New(cost int) (*Hasher, error) {
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		return nil, fmt.Errorf("passwordhash: cost %d out of range [%d,%d]", cost, bcrypt.MinCost, bcrypt.MaxCost)
	}
	cfg := DefaultConfig()
	cfg.BcryptCost = cost
	return NewWithConfig(cfg)
}

// NewWithConfig 校验完整配置并构造 Hasher。算法或参数非法一律返回错误。
func NewWithConfig(cfg Config) (*Hasher, error) {
	defaults := DefaultConfig()
	if strings.TrimSpace(cfg.Algorithm) == "" {
		cfg.Algorithm = defaults.Algorithm
	}
	cfg.Algorithm = strings.ToLower(strings.TrimSpace(cfg.Algorithm))
	if cfg.BcryptCost <= 0 {
		cfg.BcryptCost = defaults.BcryptCost
	}
	if cfg.BcryptCost < bcrypt.MinCost || cfg.BcryptCost > bcrypt.MaxCost {
		return nil, fmt.Errorf("passwordhash: cost %d out of range [%d,%d]", cfg.BcryptCost, bcrypt.MinCost, bcrypt.MaxCost)
	}
	if cfg.Argon2.MemoryKiB == 0 {
		cfg.Argon2.MemoryKiB = defaults.Argon2.MemoryKiB
	}
	if cfg.Argon2.Time == 0 {
		cfg.Argon2.Time = defaults.Argon2.Time
	}
	if cfg.Argon2.Threads == 0 {
		cfg.Argon2.Threads = defaults.Argon2.Threads
	}
	if cfg.Argon2.KeyLength == 0 {
		cfg.Argon2.KeyLength = defaults.Argon2.KeyLength
	}
	if cfg.Argon2.SaltLength == 0 {
		cfg.Argon2.SaltLength = defaults.Argon2.SaltLength
	}
	if err := validateArgon2Params(cfg.Argon2, cfg.Argon2.SaltLength); err != nil {
		return nil, err
	}
	switch cfg.Algorithm {
	case AlgorithmBcrypt, AlgorithmArgon2id:
	default:
		return nil, fmt.Errorf("passwordhash: unsupported algorithm %q", cfg.Algorithm)
	}
	return &Hasher{algorithm: cfg.Algorithm, cost: cfg.BcryptCost, argon: cfg.Argon2}, nil
}

var (
	defaultOnce   sync.Once
	defaultHasher *Hasher
	defaultErr    error
)

// Default 返回进程唯一的当前 Hasher。首次调用时从部署配置构造；无配置时
// 使用 SHA-256 预哈希 + bcrypt cost 12。无状态，可并发共享。
func Default() *Hasher {
	defaultOnce.Do(func() {
		cfg, err := FromEnv()
		if err != nil {
			defaultErr = err
			return
		}
		defaultHasher, defaultErr = NewWithConfig(cfg)
	})
	if defaultErr != nil {
		panic("passwordhash: invalid default config: " + defaultErr.Error())
	}
	return defaultHasher
}

// Hash 按当前算法生成哈希。明文长度不受 bcrypt 72 字节上限约束。
func (h *Hasher) Hash(password string) (string, error) {
	if h == nil {
		return "", fmt.Errorf("passwordhash: nil hasher")
	}
	if h.algorithm == AlgorithmArgon2id {
		return h.hashArgon2(password)
	}
	encoded, err := bcrypt.GenerateFromPassword(prehash(password), h.cost)
	if err != nil {
		return "", err
	}
	return Prefix + string(encoded), nil
}

// Verify 校验明文与哈希是否匹配。哈希非法或明文不匹配都返回 false。
func (h *Hasher) Verify(hash, password string) bool {
	if h == nil || hash == "" {
		return false
	}
	if strings.HasPrefix(hash, Argon2Prefix) {
		return h.verifyArgon2(hash, password)
	}
	input := []byte(password)
	if strings.HasPrefix(hash, Prefix) {
		input = prehash(password)
		hash = strings.TrimPrefix(hash, Prefix)
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), input) == nil
}

// IsValid checks a stored hash independently of the configured write algorithm.
// Bootstrap and account creation must accept every format Verify can consume.
func IsValid(hash string) bool {
	if strings.HasPrefix(hash, Argon2Prefix) {
		_, err := parseArgon2Hash(hash)
		return err == nil
	}
	hash = strings.TrimPrefix(hash, Prefix)
	if len(hash) != 60 || !(strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$") || strings.HasPrefix(hash, "$2y$")) {
		return false
	}
	if _, err := bcrypt.Cost([]byte(hash)); err != nil {
		return false
	}
	for _, ch := range hash[7:] {
		if !strings.ContainsRune("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", ch) {
			return false
		}
	}
	return true
}

// Cost 读取哈希中的强度：bcrypt 返回 cost，Argon2id 返回内存 KiB。
// 升级判断必须用 IsCurrent，不得只比较本方法的返回值。
func (h *Hasher) Cost(hash string) (int, error) {
	if h == nil {
		return 0, fmt.Errorf("passwordhash: nil hasher")
	}
	if strings.HasPrefix(hash, Argon2Prefix) {
		params, err := parseArgon2Params(hash)
		if err != nil {
			return 0, err
		}
		return int(params.MemoryKiB), nil
	}
	return bcrypt.Cost([]byte(strings.TrimPrefix(hash, Prefix)))
}

// IsCurrent 判断哈希是否已是当前算法且参数达标。
func (h *Hasher) IsCurrent(hash string) bool {
	if h == nil {
		return false
	}
	if strings.HasPrefix(hash, Argon2Prefix) {
		if h.algorithm != AlgorithmArgon2id {
			return false
		}
		params, err := parseArgon2Params(hash)
		return err == nil && params.MemoryKiB == h.argon.MemoryKiB &&
			params.Time == h.argon.Time && params.Threads == h.argon.Threads &&
			params.KeyLength == h.argon.KeyLength
	}
	if h.algorithm != AlgorithmBcrypt || !strings.HasPrefix(hash, Prefix) {
		return false
	}
	cost, err := h.Cost(hash)
	return err == nil && cost == h.cost
}

// Algorithm 返回当前配置的算法名。
func (h *Hasher) Algorithm() string {
	if h == nil {
		return ""
	}
	return h.algorithm
}

func (h *Hasher) hashArgon2(password string) (string, error) {
	salt := make([]byte, h.argon.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, h.argon.Time, h.argon.MemoryKiB, h.argon.Threads, h.argon.KeyLength)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("%sm=%d,t=%d,p=%d,l=%d$%s$%s", Argon2Prefix,
		h.argon.MemoryKiB, h.argon.Time, h.argon.Threads, h.argon.KeyLength,
		enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

func (h *Hasher) verifyArgon2(hash, password string) bool {
	fields, err := parseArgon2Hash(hash)
	if err != nil {
		return false
	}
	candidate := argon2.IDKey([]byte(password), fields.salt, fields.params.Time, fields.params.MemoryKiB, fields.params.Threads, fields.params.KeyLength)
	return subtle.ConstantTimeCompare(candidate, fields.key) == 1
}

type argon2Fields struct {
	params Argon2Params
	salt   []byte
	key    []byte
}

func parseArgon2Params(hash string) (Argon2Params, error) {
	fields, err := parseArgon2Hash(hash)
	if err != nil {
		return Argon2Params{}, err
	}
	return fields.params, nil
}

func parseArgon2Hash(hash string) (argon2Fields, error) {
	var out argon2Fields
	if !strings.HasPrefix(hash, Argon2Prefix) {
		return out, fmt.Errorf("passwordhash: not an argon2id hash")
	}
	parts := strings.Split(strings.TrimPrefix(hash, Argon2Prefix), "$")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return out, fmt.Errorf("passwordhash: malformed argon2id hash")
	}
	for _, item := range strings.Split(parts[0], ",") {
		key, value, ok := strings.Cut(item, "=")
		if !ok {
			return out, fmt.Errorf("passwordhash: malformed argon2id params")
		}
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return out, fmt.Errorf("passwordhash: invalid argon2id param %s: %w", key, err)
		}
		switch key {
		case "m":
			out.params.MemoryKiB = uint32(n)
		case "t":
			out.params.Time = uint32(n)
		case "p":
			// p 必须完整落在 uint8 范围内；先截断再校验会把 p=257 变成 1。
			if n > maxArgon2Threads {
				return out, fmt.Errorf("passwordhash: unsafe argon2id hash parameters: p=%d", n)
			}
			out.params.Threads = uint8(n)
		case "l":
			out.params.KeyLength = uint32(n)
		default:
			return out, fmt.Errorf("passwordhash: unknown argon2id param %s", key)
		}
	}
	enc := base64.RawStdEncoding
	var err error
	if out.salt, err = enc.DecodeString(parts[1]); err != nil {
		return out, fmt.Errorf("passwordhash: invalid argon2id salt: %w", err)
	}
	if out.key, err = enc.DecodeString(parts[2]); err != nil {
		return out, fmt.Errorf("passwordhash: invalid argon2id key: %w", err)
	}
	if err := validateArgon2Params(out.params, len(out.salt)); err != nil {
		return out, err
	}
	if len(out.key) != int(out.params.KeyLength) {
		return out, fmt.Errorf("passwordhash: argon2id key length mismatch")
	}
	return out, nil
}

// prehash 把明文压缩为固定 64 字节的十六进制摘要。
func prehash(password string) []byte {
	sum := sha256.Sum256([]byte(password))
	return []byte(hex.EncodeToString(sum[:]))
}
