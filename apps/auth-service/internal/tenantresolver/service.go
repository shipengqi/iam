// Package tenantresolver 拥有域名/邮箱到租户的发现规则。
// 它不缓存、不返回默认租户：未知域名和数据源故障都是显式失败。
package tenantresolver

import (
	"context"
	"errors"
	"net/http"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

var (
	// ErrNotFound 是权威的「没有可用租户」事实；不区分不存在、删除与停用。
	ErrNotFound = errors.New("tenant for domain not found")
)

const CodeTenantNotFound = "TENANT_NOT_FOUND"

// TenantRef 是发现所需的最小租户事实；状态判定属于 Service。
type TenantRef struct {
	ID     string
	Status string
}

// Store 是发现模块内部的数据 port。两个 adapter：GormStore 与测试内存桩。
type Store interface {
	Lookup(ctx context.Context, domain string) (TenantRef, error)
}

// Service 是域名发现的唯一规则实现：输入归一化、邮箱解析、生命周期判定与错误语义。
type Service struct{ store Store }

func New(store Store) *Service {
	if store == nil {
		panic("tenantresolver: store is required")
	}
	return &Service{store: store}
}

// ByEmail 从邮箱标识取域名后解析租户。非邮箱输入返回 400，不回退默认租户。
func (s *Service) ByEmail(ctx context.Context, identifier string) (string, error) {
	tenantDomain := domain.TenantDomainFromEmail(identifier)
	if tenantDomain == "" {
		return "", invalid("identifier must be an email address")
	}
	return s.ByDomain(ctx, tenantDomain)
}

// ByDomain 解析域名对应的活跃租户。未知域名返回 404，读取失败返回 503。
func (s *Service) ByDomain(ctx context.Context, raw string) (string, error) {
	tenantDomain := domain.NormalizeTenantDomain(raw)
	if err := domain.ValidateTenantDomain(tenantDomain); err != nil {
		return "", invalid("invalid domain")
	}
	ref, err := s.store.Lookup(ctx, tenantDomain)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", notFound()
		}
		return "", unavailable()
	}
	if ref.ID == "" || ref.Status != "active" {
		return "", notFound()
	}
	return ref.ID, nil
}

func invalid(message string) error {
	return response.NewAPIError(response.CodeValidation, message, nil)
}

func notFound() error {
	return &response.APIError{
		HTTPStatus: http.StatusNotFound,
		Code:       CodeTenantNotFound,
		Message:    "tenant for domain not found",
	}
}

func unavailable() error {
	return &response.APIError{
		HTTPStatus: http.StatusServiceUnavailable,
		Code:       response.CodeStateUnavailable,
		Message:    "tenant discovery unavailable",
	}
}
