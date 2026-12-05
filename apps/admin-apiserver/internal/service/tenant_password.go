package service

import (
	"context"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// TenantConfigReader reads current policy for the request's target tenant.
type TenantConfigReader interface {
	GetConfig(context.Context, string) (*domain.TenantConfig, error)
}

// All management and SCIM password writes cross the same policy seam. A read
// failure must never downgrade the tenant's requirements to default policy.
// The returned history count is authoritative for this request.
func (s *UserService) validatePassword(ctx context.Context, password string) (int, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return 0, err
	}
	unavailable := func() error {
		return response.NewAPIError(response.CodeStateUnavailable, "tenant password policy is unavailable", nil)
	}
	if s.policies == nil {
		return 0, unavailable()
	}
	cfg, err := s.policies.GetConfig(ctx, tenantID)
	if err != nil || cfg == nil {
		return 0, unavailable()
	}
	if err := cfg.Validate(); err != nil {
		return 0, unavailable()
	}
	if err := ValidatePasswordWithChecker(ctx, password, cfg.Password, s.leakChecker); err != nil {
		return 0, err
	}
	return cfg.Password.MaxHistory(), nil
}
