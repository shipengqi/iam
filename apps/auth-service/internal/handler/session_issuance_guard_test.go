package handler_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// 这些规则用「语法形态 + 白名单目录」而不是精确字符串，
// 因为真正的历史漂移来自「换个写法」：
//   - `&http.Cookie {`（gofmt 前带空格）
//   - `var c http.Cookie; c.Name = "iam_sso"`
//   - `sessions.Create(\n\tctx, ...)`
//
// 扫描范围是 internal/ 全树，而不是只看 handler 目录——旧版的 federation
// 就是在另一个包里自拼 Cookie 而没被守卫发现。
var (
	reCookieLiteral = regexp.MustCompile(`http\.Cookie\s*\{`)
	reSetCookie     = regexp.MustCompile(`http\.SetCookie\s*\(`)
	// 会话 Create 的签名是 Create(ctx, tenantID, userID, ttl)：四参数。
	// 只认四参形态，避免把用户/组织的 Create(ctx, x) 误报。
	reSessionCreate = regexp.MustCompile(`\.Create\s*\(\s*[^()]*,[^()]*,[^()]*,[^()]*\)`)
)

const (
	sessionIssueDir = "sessionissue"
	// contracttest 是只供测试装配的共享夹具包，不进生产二进制。它为验证 Store
	// seam 必须直接调用 Create，因此不受「生产只能走 Issuer.Issue」的源码守卫约束。
	contractTestDir = "contracttest"
)

// TestSessionCookieOnlyBuiltInSessionIssue 是源码级不变式守卫：
// 会话 Cookie 的构造、下发与清除只能发生在 sessionissue 包内。
// handler / federation 等调用方只能 `issued.Write(w)` 或 `sessionissue.Clear(w, secure)`。
// 删掉这条守卫，下沉就会在下次改动中悄悄回退（历史上前端 Cookie 字面量有 6 处）。
func TestSessionCookieOnlyBuiltInSessionIssue(t *testing.T) {
	root := ".." // internal/
	var offenders []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == sessionIssueDir || d.Name() == contractTestDir || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(src)
		rel := filepath.ToSlash(path)
		switch {
		case reCookieLiteral.MatchString(text):
			offenders = append(offenders, rel+": 直接构造 http.Cookie（属性必须来自 sessionissue）")
		case reSetCookie.MatchString(text):
			offenders = append(offenders, rel+": 直接调用 http.SetCookie（用 issued.Write / sessionissue.Clear）")
		}
		if strings.Contains(text, `"iam_sso"`) {
			offenders = append(offenders, rel+`: 使用 "iam_sso" 字面量（用 sessionissue.CookieName）`)
		}
		if reSessionCreate.MatchString(text) && rel != "../sso/versioned_store.go" {
			offenders = append(offenders, rel+": 直接调用会话 Store.Create（用 Issuer.Issue）")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/: %v", err)
	}
	if len(offenders) > 0 {
		t.Fatalf("会话 Cookie 只能由 sessionissue 构造:\n  %s", strings.Join(offenders, "\n  "))
	}
}

// TestEverySessionIssueIsFollowedByCookieWrite 守护登录交付的两条合法形态：
//
//	(a) deliverLogin(...) + writeLoginDelivery(...)  —— 会话或一次性授权事务；
//	(b) flow.Run(...) + writeLoginDelivery(...)      —— 账密入口经统一登录模块；
//	(c) sessionIss.Issue(...) + issued.Write(...)    —— 只交付会话（补充认证）。
//
// 任一形态缺了后半步都会让「服务端已建立会话但浏览器没拿到 Cookie」，
// 此前 Passkey 成功路径删掉 issued.Write 不会让任何现有测试变红。
func TestEverySessionIssueIsFollowedByCookieWrite(t *testing.T) {
	root := "../" // internal/
	var checked, offenders []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == sessionIssueDir || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(src)
		rel := filepath.ToSlash(path)
		// federation/service.go 与 authcompletion/login.go 把交付产物返回给 HTTP handler 写，
		// 属合法跨层分工；其 Write 分别由 federation_router.go 与 mfa.go 单独守护（见下）。
		if strings.Contains(rel, "federation/service.go") || strings.Contains(rel, "authcompletion/") || strings.Contains(rel, "handler/loginflow.go") {
			return nil
		}
		// authcompletion 是完成路径的深模块：签发器字段叫 issuer，仍须被同一守卫覆盖。
		hasIssuer := strings.Contains(text, "sessionIss") ||
			strings.Contains(text, "sessionissue.Issuer")
		if !hasIssuer && !strings.Contains(text, "flow.Run(") && !strings.Contains(text, ".CompletePending(") && !strings.Contains(text, ".CompleteFresh(") {
			return nil
		}
		usesDelivery := strings.Contains(text, ".CompletePending(") || strings.Contains(text, ".CompleteFresh(") || strings.Contains(text, "flow.Run(")
		usesIssue := strings.Contains(text, "sessionIss.Issue(") ||
			strings.Contains(text, ".issuer.Issue(")
		if !usesDelivery && !usesIssue {
			return nil
		}
		checked = append(checked, rel)
		if usesIssue && !strings.Contains(text, "issued.Write(") {
			offenders = append(offenders, rel+": sessionIss.Issue 后未 issued.Write")
		}
		if usesDelivery && !strings.Contains(text, "writeLoginDelivery(") {
			offenders = append(offenders, rel+": 完成认证后未 writeLoginDelivery")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/: %v", err)
	}
	if len(checked) < 3 {
		t.Fatalf("只检查到 %d 个登录交付入口，期望至少 3（router/oidc/webauthn）", len(checked))
	}
	// 账密入口只许穿过统一模块，不再各自重述认证→审计→交付顺序。
	for _, name := range []string{"router.go", "oidc_handler.go"} {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), "auth.Login(") {
			offenders = append(offenders, name+": 账密入口绕过统一登录模块")
		}
	}
	// federation 的 Issued 跨层返回：router 必须写 Cookie。
	routerSrc, err := os.ReadFile("federation_router.go")
	if err != nil {
		t.Fatalf("read federation_router.go: %v", err)
	}
	if !strings.Contains(string(routerSrc), "issued.Write(") {
		offenders = append(offenders, "federation_router.go: 联邦登录回调未下发会话 Cookie")
	}
	// authcompletion 的交付产物跨层返回给 mfa.go：必须覆盖 loginDelivery 与 reissuedSession。
	mfaSrc, err := os.ReadFile("mfa.go")
	if err != nil {
		t.Fatalf("read mfa.go: %v", err)
	}
	if !strings.Contains(string(mfaSrc), "writeLoginDelivery(") {
		offenders = append(offenders, "mfa.go: MFA 事务完成未下发登录交付结果")
	}
	if !strings.Contains(string(mfaSrc), "reissued.Issued.Write(") {
		offenders = append(offenders, "mfa.go: MFA 会话重签未下发会话 Cookie")
	}
	if len(offenders) > 0 {
		t.Fatalf("会话签发后必须下发 Cookie:\n  %s", strings.Join(offenders, "\n  "))
	}
}
