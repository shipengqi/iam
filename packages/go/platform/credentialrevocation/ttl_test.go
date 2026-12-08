package credentialrevocation

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
)

// 撤销标记的保留期必须严格长于租户可配置的最长 refresh 寿命：
// 标记先于凭据消失，已作废的轮换链就会在标记过期后重新可用。
// 这条断言把「放宽 refresh 上限」和「撤销保留期」绑在一起，
// 只改 domain 里的上限而忘了这里，测试会直接失败。
func TestDefaultRevocationTTLCoversLongestRefresh(t *testing.T) {
	if DefaultRevocationTTL <= domain.MaxTokenRefreshTTL {
		t.Fatalf("revocation marker TTL = %v, must exceed the longest refresh lifetime %v",
			DefaultRevocationTTL, domain.MaxTokenRefreshTTL)
	}
}
