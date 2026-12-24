package service

import (
	"context"
	"net/mail"
	"strings"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// UserReplaceInput describes one whole-resource User Account write. A nil
// field means "leave unchanged"; a pointer to "" means "clear". This is the
// interface SCIM PUT and PATCH cross: neither caller opens a transaction nor
// decides which invalidation the combined change implies.
type UserReplaceInput struct {
	Username          *string
	Email             *string
	Phone             *string
	DisplayName       *string
	AvatarURL         *string
	Title             *string
	UserType          *string
	PreferredLanguage *string
	Locale            *string
	Timezone          *string
	Status            *string
	Password          *string

	// Force advances the version even when no core field changed. SCIM PUT is
	// a full replacement and PATCH with only extension attributes still has
	// to move the ETag.
	Force bool
	// ExpectedVersion enforces optimistic locking inside the write transaction
	// (SCIM If-Match). 0 means unconditional write.
	ExpectedVersion int64
	// WithinTx writes dependent rows (the SCIM extension row) in the same
	// transaction as the account row.
	WithinTx func(context.Context) error
}

// Replace commits one compound account edit through the UserAccount seam:
// one load, one revocation decision, one version bump, one Audit Event.
//
// 权威边界：本方法是 SCIM 供给通道（PUT/PATCH）的入口，其权威是租户级 SCIM
// Bearer Token，由 scim.Router.authenticate 对权威 Token 存储校验后建立；该
// Token 按设计覆盖整个租户，因此这里不推导 datascope。管理面 HTTP 端点必须走
// Update/Bind*/SetStatus 等带 accountAuthority 闸门的方法，不得调用本方法。
func (s *UserService) Replace(ctx context.Context, id string, in UserReplaceInput) (*domain.User, error) {
	var passwordChanged, emailChanged, phoneChanged, statusSuspended bool
	var previousHash, tenantID, userID string
	var historyCount int

	change := AccountChange{
		Action: "user.update",
		Event:  "updated",
		WithinTx: func(txctx context.Context) error {
			if in.WithinTx != nil {
				if err := in.WithinTx(txctx); err != nil {
					return err
				}
			}
			if !passwordChanged {
				return nil
			}
			return s.passwordHistory.Record(txctx, tenantID, userID, previousHash, historyCount)
		},
		Prepare: func(c context.Context, u *domain.User) (bool, error) {
			if in.ExpectedVersion > 0 && u.Version != in.ExpectedVersion {
				return false, repository.ErrVersionConflict
			}
			changed := false
			if in.Username != nil {
				name := strings.TrimSpace(*in.Username)
				if name == "" {
					return false, response.NewAPIError(response.CodeValidation, "username cannot be empty", nil)
				}
				if u.Username != name {
					exists, err := s.repo.ExistsByUsername(c, name)
					if err != nil {
						return false, err
					}
					if exists {
						return false, response.NewAPIError(response.CodeConflict, "username already exists", nil)
					}
					u.Username = name
					changed = true
				}
			}
			if in.Email != nil {
				email := strings.ToLower(strings.TrimSpace(*in.Email))
				if email != "" {
					if _, err := mail.ParseAddress(email); err != nil {
						return false, response.NewAPIError(response.CodeValidation, "invalid email format", nil)
					}
					if u.Email != email {
						exists, err := s.repo.ExistsByEmail(c, email)
						if err != nil {
							return false, err
						}
						if exists {
							return false, response.NewAPIError(response.CodeConflict, "email already exists", nil)
						}
						emailChanged = true
					}
				} else if u.Email != "" {
					emailChanged = true
				}
				if u.Email != email {
					u.Email = email
					// 新地址尚未验证：不继承旧邮箱的验证时间，否则改绑后可绕过找回校验。
					u.EmailVerifiedAt = nil
					changed = true
				}
			}
			if in.Phone != nil {
				phone := strings.TrimSpace(*in.Phone)
				if phone != "" {
					if !phoneRe.MatchString(phone) {
						return false, response.NewAPIError(response.CodeValidation, "invalid phone format", nil)
					}
					if u.Phone != phone {
						exists, err := s.repo.ExistsByPhone(c, phone)
						if err != nil {
							return false, err
						}
						if exists {
							return false, response.NewAPIError(response.CodeConflict, "phone already exists", nil)
						}
						phoneChanged = true
					}
				} else if u.Phone != "" {
					phoneChanged = true
				}
				if u.Phone != phone {
					u.Phone = phone
					// 新号码尚未验证：不继承旧号码的验证时间。
					u.PhoneVerifiedAt = nil
					changed = true
				}
			}
			if in.Status != nil {
				status := *in.Status
				if status != domain.AccountActive && status != domain.AccountSuspended {
					return false, response.NewAPIError(response.CodeValidation, "invalid status", nil)
				}
				if u.Status != status {
					u.Status = status
					changed = true
				}
				statusSuspended = status == domain.AccountSuspended
			}
			if in.Password != nil {
				count, err := s.validatePassword(c, *in.Password)
				if err != nil {
					return false, err
				}
				if err := s.passwordHistory.RejectReuse(c, u.TenantID, u.ID, u.PasswordHash, *in.Password, count); err != nil {
					return false, err
				}
				hash, err := HashPassword(*in.Password)
				if err != nil {
					return false, err
				}
				previousHash, historyCount = u.PasswordHash, count
				tenantID, userID = u.TenantID, u.ID
				u.PasswordHash = hash
				passwordChanged = true
				changed = true
			}
			for _, edit := range []struct {
				target *string
				value  *string
			}{
				{&u.DisplayName, in.DisplayName}, {&u.AvatarURL, in.AvatarURL},
				{&u.Title, in.Title}, {&u.UserType, in.UserType},
				{&u.PreferredLanguage, in.PreferredLanguage}, {&u.Locale, in.Locale},
				{&u.Timezone, in.Timezone},
			} {
				if edit.value == nil {
					continue
				}
				value := strings.TrimSpace(*edit.value)
				if *edit.target != value {
					*edit.target = value
					changed = true
				}
			}
			if !changed && !in.Force {
				return true, nil
			}
			return false, nil
		},
		RevokeFor: func(*domain.User) platformcred.Reason {
			// One invalidation is enough for any combination of credential
			// changes; the reason names the strongest one present.
			switch {
			case passwordChanged:
				return platformcred.ReasonPasswordReset
			case emailChanged:
				return ReasonEmailChanged
			case phoneChanged:
				return ReasonPhoneChanged
			case statusSuspended:
				return platformcred.ReasonDisabled
			default:
				return ""
			}
		},
	}
	return s.account.Apply(ctx, id, change)
}

// DeleteWith commits dependent-row cleanup with the account soft delete.
// 与 Replace 相同，只由 SCIM 供给通道调用；管理面删除走 Delete（带闸门）。
func (s *UserService) DeleteWith(ctx context.Context, id string, withinTx func(context.Context) error) error {
	return s.account.RemoveWith(ctx, id, withinTx)
}

// DeleteWithVersion 把 SCIM 的 If-Match 版本要求带进删除事务：
// expectedVersion 为 0 表示请求没有条件头，保持无条件删除语义。
func (s *UserService) DeleteWithVersion(ctx context.Context, id string, expectedVersion int64,
	withinTx func(context.Context) error) error {
	return s.account.RemoveWithVersion(ctx, id, expectedVersion, withinTx)
}
