package authapp

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestMainWiresMFAChallengeRedisStore 是源码级装配断言：
// 防止生产 build.go 漏注入 challenge store 或把 Redis 退回内存 adapter。
func TestMainWiresMFAChallengeRedisStore(t *testing.T) {
	src, err := os.ReadFile("build.go")
	if err != nil {
		t.Fatalf("read build.go: %v", err)
	}
	text := string(src)
	for _, fragment := range []string{
		"mfachallenge.NewRedisStore(rdb)",
		"authUC.SetChallengeStore(challengeStore)",
		"authRouter.SetMFAChallengeLogin(challengeStore, sessionIss)",
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("build.go missing wiring: %s", fragment)
		}
	}
	if strings.Contains(text, "mfachallenge.NewMemoryStore(") {
		t.Fatal("production build.go must not fall back to memory challenge store")
	}
	// 顺序保证：先构造 Redis store，再注入两个消费者。
	construct := strings.Index(text, "mfachallenge.NewRedisStore(rdb)")
	injectUC := strings.Index(text, "authUC.SetChallengeStore(")
	injectRouter := strings.Index(text, "authRouter.SetMFAChallengeLogin(")
	if construct < 0 || injectUC < construct || injectRouter < injectUC {
		t.Fatalf("wiring order wrong: construct=%d injectUC=%d injectRouter=%d", construct, injectUC, injectRouter)
	}
}

// TestMainWiresAuthenticationContext 防止生产 main 漏注入认证上下文的两个新依赖：
//   - 授权事务存储：关闭 SSO 的租户没有它就无法完成本次授权（503）；
//   - 因子读取器：没有它就无法区分「还差因子」与「必须先绑定」，
//     只有 Passkey 的用户会继续被要求一个不存在的 TOTP（P1-07/N12）。
func TestMainWiresAuthenticationContext(t *testing.T) {
	src, err := os.ReadFile("build.go")
	if err != nil {
		t.Fatalf("read build.go: %v", err)
	}
	text := string(src)
	for _, pattern := range []string{
		`sessionIss\.SetTransactions\(\s*authtxn\.New\(\s*one\s*\)\s*\)`,
		`authUC\.SetFactorReader\(\s*authn\.NewGormFactorReader\(\s*store\s*\)\s*\)`,
		`webAuthnRouter\.SetAuthentication\(\s*authUC\s*,\s*challengeStore\s*\)`,
		`authRouter\.SetIssuer\(\s*cfg\.Issuer\s*\)`,
		`webAuthnRouter\.SetIssuer\(\s*cfg\.Issuer\s*\)`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("build.go missing authentication context wiring: %s", pattern)
		}
	}
	for _, forbidden := range []string{
		"authn.NewMemoryFactorReader(",
		"authtxn.New(onetime.NewMemoryBackend(",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("生产 build.go 不得使用内存实现: %s", forbidden)
		}
	}
}

// TestMainWiresSingleSessionIssuer 防止任何一个登录入口绕过 sessionissue。
//
// 断言的是「实参是谁」而不是「出现过某个片段」：
// 把构造函数换成 sessionissue.New(tenantadmission.NewStubAdmission(), …) 也会让
// 五个入口全部失去准入约束，旧的片段计数断言抓不到这种改法。
func TestMainWiresSingleSessionIssuer(t *testing.T) {
	src, err := os.ReadFile("build.go")
	if err != nil {
		t.Fatalf("read build.go: %v", err)
	}
	text := string(src)

	if !regexp.MustCompile(`sessionissue\.New\(\s*admission\s*,\s*sessionStore\s*\)`).MatchString(text) {
		t.Fatal("build.go 必须用 sessionissue.New(admission, sessionStore) 构造签发器")
	}
	for _, forbidden := range []string{
		"sessionissue.NewStub(",
		"tenantadmission.NewStubAdmission(",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("生产 build.go 不得使用测试替身: %s", forbidden)
		}
	}

	// 四个消费方必须拿到同一个实例变量。
	for _, pattern := range []string{
		`authRouter\.SetMFAChallengeLogin\(\s*challengeStore\s*,\s*sessionIss\s*\)`,
		`oidcRouter\.SetSSO\(\s*sessionStore\s*,\s*sessionIss\s*\)`,
		`handler\.NewWebAuthnRouter\(\s*manager\s*,\s*sessionStore\s*,\s*sessionIss\s*\)`,
		`sessionIss\s*,\s*cfg\.Issuer\s*,\s*samlProvider\s*\)`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("build.go missing session issuer wiring: %s", pattern)
		}
	}
}

// TestMainWiresSingleAdmissionInstance 防止 build.go 再造第二个准入实例
// （就是已删除的 Gorm 配置读取封装那种第二个 cache / 第二个 Invalidate）：
// 全进程只能 NewService 一次，且所有消费者拿到同一个 admission 变量。
func TestMainWiresSingleAdmissionInstance(t *testing.T) {
	src, err := os.ReadFile("build.go")
	if err != nil {
		t.Fatalf("read build.go: %v", err)
	}
	text := string(src)

	if got := strings.Count(text, "tenantadmission.NewService("); got != 1 {
		t.Fatalf("build.go must construct exactly one admission service, got %d", got)
	}
	for _, pattern := range []string{
		`(?s)usecase\.NewAuthUsecase\(.*?admission\s*\)`,
		`(?s)oidc\.NewFlow\(.*?admission\s*\)`,
		`(?s)grpcserver\.NewServer\(.*?admission\s*[,)]`,
		`(?s)handler\.NewCaptchaRouter\(\s*captchas\s*,\s*admission\s*\)`,
		`(?s)handler\.NewPublicRouter\(\s*admission\s*,\s*store\s*\)`,
		`(?s)handler\.NewOIDCRouter\(.*?admission\s*\)`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("build.go missing admission wiring: %s", pattern)
		}
	}
	// 字符串拆开书写：这些符号必须从仓库消失，而这条源码级断言自身
	// 不应把仓库级 grep 结果污染成假阳性。
	for _, forbidden := range []string{
		"Set" + "Admission(",
		"Set" + "CaptchaAfter(",
		"Set" + "Config" + "Reader(",
		"CAPTCHA" + "_AFTER",
		"New" + "Gorm" + "Config" + "Reader(",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("build.go must not contain removed wiring: %s", forbidden)
		}
	}
}

// TestMainWiresPolicySnapshot 防止生产 build.go 漏注入策略快照或漏订阅失效消息。
// 两者缺一都会让策略内存退化为「永不失效的陈旧快照」，比 DB 直读更危险。
func TestMainWiresPolicySnapshot(t *testing.T) {
	src, err := os.ReadFile("build.go")
	if err != nil {
		t.Fatalf("read build.go: %v", err)
	}
	text := string(src)
	for _, pattern := range []string{
		`policysnapshot\.NewWithStore\(`,
		`policysnapshot\.NewGormSource\(`,
		`SetPolicyChecker\(policySnapshots\)`,
		`queue\.Subscribe\([^\n]*"policy"`,
		`reconciler\.HandlePolicyEvent\(`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("build.go missing policy snapshot wiring: %s", pattern)
		}
	}
}

// TestMainWiresPersistentJWKS 防止生产 main 回退到启动即随机生成密钥：
// 那样多副本 JWKS 不一致，水平扩展下 A 签发的 token B 验不过。
func TestMainWiresPersistentJWKS(t *testing.T) {
	src, err := os.ReadFile("build.go")
	if err != nil {
		t.Fatalf("read build.go: %v", err)
	}
	text := string(src)
	for _, pattern := range []string{
		`oidc\.NewGormKeyStore\(store\)`,
		`oidc\.EnsureActiveKey\([^\n]*keys, oidc\.NewGormKeyStore\(store\)\)`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("build.go missing persistent JWKS wiring: %s", pattern)
		}
	}
	if regexp.MustCompile(`keys\.GenerateKey\(\)`).MatchString(text) {
		t.Fatal("build.go must not generate a fresh signing key on every boot")
	}
}

// TestMainWiresPolicyWarmupAndReconcile 防止生产 main 漏装配启动预热或定时对账：
// 两者缺一会让 "MQ 丢消息" 成为永久不一致（只有 30s TTL 的惰性过期）。
func TestMainWiresPolicyWarmupAndReconcile(t *testing.T) {
	src, err := os.ReadFile("build.go")
	if err != nil {
		t.Fatalf("read build.go: %v", err)
	}
	text := string(src)
	for _, pattern := range []string{
		`policysnapshot\.NewGormVersionSource\(store\)`,
		`policySnapshots\.WarmUp\(bootstrapCtx, knownTenants\)`,
		`reconciler\.RecordLoaded\(bootstrapCtx, knownTenants\)`,
		`reconciler\.Start\(subCtx\)`,
		`policysnapshot\.NewReconciler\(policySnapshots, versionSource, cfg\.Reconcile\)`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("build.go missing warmup/reconcile wiring: %s", pattern)
		}
	}
}

// TestMainWiresMQToReconciler 防止 MQ 消费回退到无版本判断的直接 Invalidate：
// 那样变更风暴下会重复全量重载同一租户策略。
func TestMainWiresMQToReconciler(t *testing.T) {
	src, err := os.ReadFile("build.go")
	if err != nil {
		t.Fatalf("read build.go: %v", err)
	}
	text := string(src)
	if !regexp.MustCompile(`reconciler\.HandlePolicyEvent\(eventCtx, ev\)`).MatchString(text) {
		t.Fatal("build.go must route policy events through reconciler (version-aware)")
	}
}
