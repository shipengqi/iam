package oidc_test

import (
	"os"
	"testing"
)

// 这些用例覆盖本地开发下的明文私钥落库路径，显式声明 test 环境；
// 非本地环境缺少 IDP_ENCRYPTION_KEY 时 secret.Encrypt 会 fail closed。
func TestMain(m *testing.M) {
	if os.Getenv("APP_ENV") == "" {
		_ = os.Setenv("APP_ENV", "test")
	}
	os.Exit(m.Run())
}
