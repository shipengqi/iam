package oidc

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
)

// 与 credentialrevocation 的同名守卫成对存在：两个撤销实现都必须覆盖
// 租户可配置的最长 refresh 寿命，否则被作废的 family 会在标记过期后复活。
func TestDefaultRevocationTTLCoversLongestRefresh(t *testing.T) {
	if DefaultRevocationTTL <= domain.MaxTokenRefreshTTL {
		t.Fatalf("revocation marker TTL = %v, must exceed the longest refresh lifetime %v",
			DefaultRevocationTTL, domain.MaxTokenRefreshTTL)
	}
}
