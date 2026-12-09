// Package parstore 把「一次已推送的授权请求」收进一个深模块（RFC 9126）。
//
// 存在理由：/oauth2/authorize 只接受 request_uri 时，授权参数必须由服务端
// 在 PAR 阶段完成校验并保存，authorize 再按引用取回。这里的契约与
// authtxn 一致：不透明随机 token、一次性消费、TTL 过期、系统故障恒为 503。
//
// 与 authtxn 的区别只在载荷：PAR 记录还没有「已认证主体」，它只有请求参数
// 与所属租户/客户端，因此不能复用 authtxn.Transaction（其 Issue 要求主体完整）。
package parstore

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// TTL 是 request_uri 的存活时间。RFC 9126 §2.2 要求它只覆盖「PAR → authorize」
// 这一段，与授权码同量级即可；过长会扩大重放窗口。
const TTL = 60 * time.Second

// RequestURIPrefix 是 RFC 9126 规定的 request_uri 前缀。
const RequestURIPrefix = "urn:ietf:params:oauth:request_uri:"

// ErrInvalidRequestURI 表示 request_uri 不存在、已过期或已被消费。
var ErrInvalidRequestURI = errors.New("parstore: unknown or expired request_uri")

// Record 是一次 PAR 推送的完整载荷。Params 保存 authorize 需要的全部参数，
// authorize 不得再从 URL query 读取这些字段（否则 PAR 校验形同虚设）。
type Record struct {
	TenantID string     `json:"tenant_id"`
	ClientID string     `json:"client_id"`
	Params   url.Values `json:"params"`
}

// Store 是 PAR 存储的唯一 seam。
type Store interface {
	// Push 保存一次推送并返回 request_uri；参数非法返回 400，存储故障返回 503。
	Push(ctx context.Context, rec Record) (string, error)
	// Take 原子消费；缺失/过期 → ErrInvalidRequestURI，存储故障 → 503。
	Take(ctx context.Context, requestURI string) (Record, error)
}

// 记录缺失是协议错误（invalid_request），系统故障恒为 503。
var recordPolicy = onetime.Policy{
	NotFound: ErrInvalidRequestURI,
	Message:  "pushed authorization request store temporarily unavailable",
	Details:  map[string]any{"kind": "pushed_authorization_request"},
}

type service struct {
	cred onetime.Credential
	ttl  time.Duration
}

// New 构造 PAR 存储；cred 为空是装配错误。
func New(cred onetime.Credential) Store { return NewWithTTL(cred, TTL) }

// NewWithTTL 允许注入更短的 TTL（测试用）；ttl <= 0 时使用 TTL。
func NewWithTTL(cred onetime.Credential, ttl time.Duration) Store {
	if cred == nil {
		panic("parstore: credential store is required")
	}
	if ttl <= 0 {
		ttl = TTL
	}
	return &service{cred: cred, ttl: ttl}
}

func recordKey(token string) string { return "iam:par:" + onetime.Digest(token) }

func (s *service) Push(ctx context.Context, rec Record) (string, error) {
	if strings.TrimSpace(rec.TenantID) == "" || strings.TrimSpace(rec.ClientID) == "" {
		return "", response.NewAPIError(response.CodeValidation, "pushed authorization request is incomplete", nil)
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "generate request_uri failed", nil)
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	if err := s.cred.Issue(ctx, recordKey(token), rec, s.ttl); err != nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "pushed authorization request store temporarily unavailable", nil)
	}
	return RequestURIPrefix + token, nil
}

func (s *service) Take(ctx context.Context, requestURI string) (Record, error) {
	requestURI = strings.TrimSpace(requestURI)
	if !strings.HasPrefix(requestURI, RequestURIPrefix) {
		return Record{}, ErrInvalidRequestURI
	}
	token := strings.TrimPrefix(requestURI, RequestURIPrefix)
	if token == "" {
		return Record{}, ErrInvalidRequestURI
	}
	var rec Record
	if err := s.cred.Take(ctx, recordKey(token), &rec).Resolve(recordPolicy); err != nil {
		return Record{}, err
	}
	return rec, nil
}

var _ Store = (*service)(nil)
