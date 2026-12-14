package repository

import (
	"context"
	"encoding/json"

	"github.com/iam-platform/iam/packages/go/domain"
)

// UserRepository 管理用户，所有操作在租户上下文内。
type UserRepository interface {
	Create(ctx context.Context, u *domain.User) error
	// CreateWithOrgs 在单个权威事务内写账号与初始成员关系。
	// input 描述完整意图（不含密码哈希），用于同次操作收据的幂等回取。
	CreateWithOrgs(ctx context.Context, u *domain.User, bindings []domain.UserOrg, input json.RawMessage) (*domain.User, error)
	GetByID(ctx context.Context, id string) (*domain.User, error)
	// ListByIDs 批量读取用户展示字段，按 IN 顺序不保证，调用方按 ID 建索引。
	ListByIDs(ctx context.Context, ids []string) ([]domain.User, error)
	GetByPhone(ctx context.Context, phone string) (*domain.User, error)
	GetByEmail(ctx context.Context, email string) (*domain.User, error)
	GetByUsername(ctx context.Context, username string) (*domain.User, error)
	List(ctx context.Context, offset, limit int) ([]domain.User, error)
	ListByOrg(ctx context.Context, orgID string, offset, limit int) ([]domain.User, error)
	Update(ctx context.Context, u *domain.User) error
	Delete(ctx context.Context, id string) error // 软删除
	// DeleteVersion 只在存储版本仍等于 expectedVersion 时软删除。
	// 版本已被其他写入推进时返回 ErrVersionConflict，调用方必须重读：
	// 条件删除（If-Match）的判定与写入因此发生在同一事务内。
	DeleteVersion(ctx context.Context, id string, expectedVersion int64) error
	ExistsByPhone(ctx context.Context, phone string) (bool, error)
	ExistsByEmail(ctx context.Context, email string) (bool, error)
	ExistsByUsername(ctx context.Context, username string) (bool, error)
	// SetOrgs 替换用户的组织关联。
	SetOrgs(ctx context.Context, userID string, bindings []domain.UserOrg) error
	GetOrgs(ctx context.Context, userID string) ([]domain.UserOrg, error)
	SetMembershipStatus(ctx context.Context, userID, id, status string) error
	MembershipHistory(ctx context.Context, userID string) ([]domain.UserOrg, error)
}
