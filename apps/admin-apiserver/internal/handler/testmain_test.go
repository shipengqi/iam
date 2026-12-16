package handler_test

import (
	"os"
	"testing"
)

// handler 测试在本地明文配置模式下运行；非本地环境缺少密钥时 secret.Encrypt fail closed。
func TestMain(m *testing.M) {
	if os.Getenv("APP_ENV") == "" {
		_ = os.Setenv("APP_ENV", "test")
	}
	os.Exit(m.Run())
}
