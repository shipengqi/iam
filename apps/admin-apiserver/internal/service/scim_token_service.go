package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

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
type SCIMTokenService struct {
	repo  repository.SCIMTokenRepository
	users UserDirectory
}

func NewSCIMTokenService(repo repository.SCIMTokenRepository, users UserDirectory) *SCIMTokenService {
	return &SCIMTokenService{repo: repo, users: users}
}

// Create 返回落库记录与仅此一次可见的明文 Token。
func (s *SCIMTokenService) Create(ctx context.Context, in SCIMTokenCreateInput) (*domain.SCIMToken, string, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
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
	return s.repo.List(ctx)
}

func (s *SCIMTokenService) Revoke(ctx context.Context, id string) error {
	return s.repo.Revoke(ctx, id)
}
