package tenantresolver

import "context"

// StaticStore 是无数据库装配与测试用的 Lookup adapter。它消费与 GormStore
// 相同的 TenantRef，规则仍在 Service 内，不会出现第二套发现语义。
type StaticStore struct{ Entries map[string]TenantRef }

func (s StaticStore) Lookup(_ context.Context, tenantDomain string) (TenantRef, error) {
	ref, ok := s.Entries[tenantDomain]
	if !ok {
		return TenantRef{}, ErrNotFound
	}
	return ref, nil
}

var _ Store = StaticStore{}
