package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// SCIMTokenCreateInput 是 SCIM Token 写端点的解码目标。
type SCIMTokenCreateInput struct {
	Name   string `json:"name"`
	UserID string `json:"user_id"`
}

// UserDirectory 是 SCIM Token 绑定主体所需的只读用户能力；
// 由 *UserService 自然满足，避免 TokenService 直接触碰用户仓储。
type UserDirectory interface {
	Get(ctx context.Context, id string) (*domain.User, error)
}

// SCIMTokenService 负责一次性 Token 的生成、哈希、主体校验与仓储调用。
//
// SCIM 数据面按设计不做 RBAC 判定：Bearer Token 本身就是权威，`/scim/v2/Users/*`
// 的读写删直接作用于租户内任意账号。因此签发口是唯一需要闸门的地方——它必须
// 证明调用方持有租户级范围，否则一个只在本组织内持有 scim-token:create 的
// 运维账号就能铸造出租户级供给凭据，绕过 /api/v1/users/:id/* 的账号闸门。
type SCIMTokenService struct {
	repo   repository.SCIMTokenRepository
	users  UserDirectory
	scopes ScopeResolver
}

func NewSCIMTokenService(repo repository.SCIMTokenRepository, users UserDirectory, scopes ScopeResolver) *SCIMTokenService {
	// 缺少权威范围时不能降级成「放行」：Token 是租户级供给凭据。
	if scopes == nil {
		panic("service: SCIM token scope resolver is required")
	}
	return &SCIMTokenService{repo: repo, users: users, scopes: scopes}
}

// tokenAuthority 要求租户级范围。范围不可判定返回 503，组织级范围返回 403。
func (s *SCIMTokenService) tokenAuthority(ctx context.Context, routeID string) error {
	return datascope.NewGate(s.scopes).RequireTenantWide(ctx, routeID,
		"managing SCIM tokens requires tenant-level authority")
}

// Create 返回落库记录与仅此一次可见的明文 Token。
func (s *SCIMTokenService) Create(ctx context.Context, in SCIMTokenCreateInput) (*domain.SCIMToken, string, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, "", err
	}
	// 闸门先于主体查询：越权调用无法据响应判断某个 user_id 是否存在。
	if err := s.tokenAuthority(ctx, "createSCIMToken"); err != nil {
		return nil, "", err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "scim-token"
	}
	// 主体优先取请求体，其次取已认证上下文；Token 必须绑定到具体用户才能支持 /Me。
	subject := strings.TrimSpace(in.UserID)
	if subject == "" {
		subject, _ = domain.UserIDFromContext(ctx)
	}
	if subject == "" {
		return nil, "", response.NewAPIError(response.CodeValidation, "user_id is required for SCIM token", nil)
	}
	if _, err := s.users.Get(ctx, subject); err != nil {
		return nil, "", err
	}
	token := NewSecretToken(32)
	sum := sha256.Sum256([]byte(token))
	record := &domain.SCIMToken{
		ID: newID("scimt"), TenantID: tenantID,
		Name: name, UserID: &subject, Prefix: token[:8], TokenHash: hex.EncodeToString(sum[:]),
		CreatedAt: time.Now().UTC(),
	}
	if err := s.repo.Create(ctx, record); err != nil {
		return nil, "", err
	}
	return record, token, nil
}

func (s *SCIMTokenService) List(ctx context.Context) ([]domain.SCIMToken, error) {
	if err := s.tokenAuthority(ctx, "listSCIMTokens"); err != nil {
		return nil, err
	}
	return s.repo.List(ctx)
}

func (s *SCIMTokenService) Revoke(ctx context.Context, id string) error {
	if err := s.tokenAuthority(ctx, "revokeSCIMToken"); err != nil {
		return err
	}
	return mapNotFound(s.repo.Revoke(ctx, id), "scim token not found")
}
