// Package authtxn 把「一次已完成认证 ↔ 一个授权请求」的短时事务收进一个深模块。
//
// 存在理由：SSO 关闭时不能建立可跨应用复用的长期会话，但用户仍必须能完成
// 本次授权（P1-06）。事务因此只绑定原授权请求的全部条件——client、回调、
// response_type、scope/resource、state、nonce、PKCE——并在 /authorize 一次性消费。
//
// 契约：
//   - Issue 返回不透明随机 token，载荷含可信认证上下文与请求绑定；
//   - Take 原子「取回并删除」：同一 token 只能完成一次授权；
//   - 事务缺失/过期是业务错误，存储故障只能是 503，绝不降级为「无效事务」。
package authtxn

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/url"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// TTL 是事务的最长存活时间。它只需覆盖「登录 → 跳 authorize」这一段，
// 与授权码 5 分钟对齐；不随会话或 Token 寿命延长。
const TTL = 5 * time.Minute

// ErrInvalidTransaction 表示事务不存在、已过期或已被消费。
var ErrInvalidTransaction = errors.New("authtxn: invalid or expired authorization transaction")

// Binding 是原授权请求中必须逐项复现的条件。
// 任何一项不一致都不得完成事务：否则同一事务可被改投其他客户端或回调。
type Binding struct {
	ClientID            string `json:"client_id"`
	RedirectURI         string `json:"redirect_uri"`
	ResponseType        string `json:"response_type,omitempty"`
	Scope               string `json:"scope"`
	State               string `json:"state,omitempty"`
	Nonce               string `json:"nonce,omitempty"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	Resource            string `json:"resource,omitempty"`
}

// Matches 报告另一份绑定是否与本次授权请求完全一致。
func (b Binding) Matches(other Binding) bool {
	return b.ClientID == other.ClientID &&
		b.RedirectURI == other.RedirectURI &&
		b.ResponseType == other.ResponseType &&
		b.Scope == other.Scope &&
		b.State == other.State &&
		b.Nonce == other.Nonce &&
		b.CodeChallenge == other.CodeChallenge &&
		b.CodeChallengeMethod == other.CodeChallengeMethod &&
		b.Resource == other.Resource
}

// Empty 报告绑定是否缺少完成授权所必需的字段。
func (b Binding) Empty() bool {
	return b.ClientID == "" || b.RedirectURI == "" || b.CodeChallenge == ""
}

// Transaction 是一次已完成认证与一个授权请求的绑定。
type Transaction struct {
	Subject      authn.Context `json:"subject"`
	Binding      Binding       `json:"binding"`
	Requirements url.Values    `json:"requirements,omitempty"`
	Fresh        bool          `json:"fresh,omitempty"`
	// ConsentPause distinguishes a paused consent request from fresh login evidence.
	ConsentPause  bool   `json:"consent_pause,omitempty"`
	SessionHandle string `json:"session_handle,omitempty"`
}

// Store 是事务存储的唯一 seam。
type Store interface {
	// Issue 写入事务并返回不透明 token；参数非法返回 400，存储故障返回 503。
	Issue(ctx context.Context, txn Transaction) (string, error)
	// Inspect 只读查看未消费事务（供同意页展示应用与权限清单，不消费事务）。
	Inspect(ctx context.Context, token string) (Transaction, error)
	// Take 原子消费；缺失/过期 → ErrInvalidTransaction，存储故障 → 503。
	Take(ctx context.Context, token string) (Transaction, error)
}

// 事务策略：缺失是领域错误，系统故障恒为 503（由 onetime 唯一决定）。
var txnPolicy = onetime.Policy{
	NotFound: ErrInvalidTransaction,
	Message:  "authorization transaction store temporarily unavailable",
	Details:  map[string]any{"kind": "authorization_transaction"},
}

type service struct {
	cred onetime.Credential
	ttl  time.Duration
}

// New 构造事务存储；cred 为空是装配错误。
func New(cred onetime.Credential) Store {
	if cred == nil {
		panic("authtxn: credential store is required")
	}
	return &service{cred: cred, ttl: TTL}
}

func txnKey(token string) string { return "iam:authtxn:" + onetime.Digest(token) }

func (s *service) Issue(ctx context.Context, txn Transaction) (string, error) {
	if err := txn.Subject.Validate(); err != nil {
		return "", response.NewAPIError(response.CodeValidation, "authentication context is incomplete", nil)
	}
	if txn.Binding.Empty() {
		return "", response.NewAPIError(response.CodeValidation, "authorization binding is incomplete", nil)
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "generate authorization transaction failed", nil)
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	if err := s.cred.Issue(ctx, txnKey(token), txn, s.ttl); err != nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "authorization transaction store temporarily unavailable", nil)
	}
	return token, nil
}

func (s *service) Inspect(ctx context.Context, token string) (Transaction, error) {
	if token == "" {
		return Transaction{}, ErrInvalidTransaction
	}
	inspector, ok := s.cred.(onetime.Inspector)
	if !ok {
		return Transaction{}, response.NewAPIError(response.CodeStateUnavailable,
			"authorization transaction inspection unavailable", nil)
	}
	var txn Transaction
	if err := inspector.Inspect(ctx, txnKey(token), &txn).Resolve(txnPolicy); err != nil {
		return Transaction{}, err
	}
	return txn, nil
}

func (s *service) Take(ctx context.Context, token string) (Transaction, error) {
	if token == "" {
		return Transaction{}, ErrInvalidTransaction
	}
	var txn Transaction
	if err := s.cred.Take(ctx, txnKey(token), &txn).Resolve(txnPolicy); err != nil {
		return Transaction{}, err
	}
	return txn, nil
}

var _ Store = (*service)(nil)
