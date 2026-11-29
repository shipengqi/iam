package sessionissue

import (
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
)

// NewStub 构造不依赖真实准入实现的签发器：默认放行、默认租户配置。
// 定位与 tenantadmission.StubAdmission 一致——生产用 New，测试与工具用 NewStub。
// 它只有两个调用方：测试装配与未来需要「无策略建会话」的运维脚本；认证入口必须用 New。
func NewStub(sessions sso.Store) *Issuer {
	issuer, err := New(tenantadmission.NewStubAdmission(), sessions)
	if err != nil {
		panic(err) // sessions 为 nil 属调用方写错
	}
	return issuer
}
