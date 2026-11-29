package repository

import (
	"context"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

type GormUserRepository struct{ store *db.Store }

func NewGormUserRepository(store *db.Store) *GormUserRepository {
	return &GormUserRepository{store: store}
}

func (r *GormUserRepository) scoped(ctx context.Context) (*gorm.DB, error) {
	return db.QueryTenant(ctx, r.store)
}

func (r *GormUserRepository) Create(ctx context.Context, u *domain.User) error {
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	return s.Create(u).Error
}

func (r *GormUserRepository) GetByID(ctx context.Context, id string) (*domain.User, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var u domain.User
	err = s.First(&u, "id = ?", id).Error
	if isNotFound(err) {
		return nil, ErrNotFound
	}
	return &u, err
}

func (r *GormUserRepository) getByField(ctx context.Context, field, value string) (*domain.User, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var u domain.User
	// field 由内部调用方传入固定列名（phone/email/username），不接受用户输入。
	err = s.Where(field+" = ?", value).First(&u).Error
	if isNotFound(err) {
		return nil, ErrNotFound
	}
	return &u, err
}

func (r *GormUserRepository) GetByPhone(ctx context.Context, phone string) (*domain.User, error) {
	return r.getByField(ctx, "phone", phone)
}
func (r *GormUserRepository) GetByEmail(ctx context.Context, email string) (*domain.User, error) {
	return r.getByField(ctx, "email", email)
}
func (r *GormUserRepository) GetByUsername(ctx context.Context, username string) (*domain.User, error) {
	return r.getByField(ctx, "username", username)
}

func (r *GormUserRepository) List(ctx context.Context, offset, limit int) ([]domain.User, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var list []domain.User
	err = s.Order("created_at DESC").Offset(offset).Limit(limit).Find(&list).Error
	return list, err
}

func (r *GormUserRepository) ListByOrg(ctx context.Context, orgID string, offset, limit int) ([]domain.User, error) {
	// JOIN user_orgs 后两表都有 tenant_id：表限定由 TenantOf 从结构上生成，
	// 不再由调用方手写，从根本上消除 HANDOFF §292 的歧义复发点。
	spec, err := db.TenantOf(ctx, "users")
	if err != nil {
		return nil, err
	}
	s, err := r.store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	var list []domain.User
	err = s.Joins("JOIN user_orgs ON user_orgs.user_id = users.id AND user_orgs.tenant_id = users.tenant_id").
		Where("user_orgs.org_id = ?", orgID).
		Offset(offset).Limit(limit).Find(&list).Error
	return list, err
}

func (r *GormUserRepository) Update(ctx context.Context, u *domain.User) error {
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	return s.Save(u).Error
}

func (r *GormUserRepository) Delete(ctx context.Context, id string) error {
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	// 软删除：GORM 的 DeletedAt 字段自动转为 UPDATE deleted_at。
	return s.Delete(&domain.User{}, "id = ?", id).Error
}

func (r *GormUserRepository) existsByField(ctx context.Context, field, value string) (bool, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return false, err
	}
	var count int64
	err = s.Model(&domain.User{}).Where(field+" = ? AND deleted_at IS NULL", value).Count(&count).Error
	return count > 0, err
}

func (r *GormUserRepository) ExistsByPhone(ctx context.Context, phone string) (bool, error) {
	return r.existsByField(ctx, "phone", phone)
}
func (r *GormUserRepository) ExistsByEmail(ctx context.Context, email string) (bool, error) {
	return r.existsByField(ctx, "email", email)
}
func (r *GormUserRepository) ExistsByUsername(ctx context.Context, username string) (bool, error) {
	return r.existsByField(ctx, "username", username)
}

func (r *GormUserRepository) SetOrgs(ctx context.Context, userID string, bindings []domain.UserOrg) error {
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	return s.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("user_id = ?", userID).Delete(&domain.UserOrg{}).Error; err != nil {
			return err
		}
		if len(bindings) == 0 {
			return nil
		}
		return tx.Create(&bindings).Error
	})
}

func (r *GormUserRepository) GetOrgs(ctx context.Context, userID string) ([]domain.UserOrg, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var list []domain.UserOrg
	err = s.Where("user_id = ?", userID).Find(&list).Error
	return list, err
}

var _ UserRepository = (*GormUserRepository)(nil)
