// Package scopecheck 把 OAuth 授权面（scope）与 RBAC 语义坐标
// (resource, action) 的对应关系收进一个纯函数模块。
//
// 为什么单独成模块：Authorize 判定、token 签发与权限点目录三处都需要
// 同一套覆盖规则。两套实现会直接产生「签发了 scope 却判不过」或相反
// 的越权窗口，因此这里只允许有一份。
package scopecheck

import "strings"

// Builtins 是 OIDC 内建 scope：它们是声明而非能力，不覆盖任何业务坐标，
// 但任何客户端都可以请求，且不受权限点目录约束。
var Builtins = map[string]bool{
	"openid": true, "profile": true, "email": true, "phone": true,
}

// IAMAdminCode 是 IAM 内建的管理权限码：只有它能通配全部语义坐标。
// 应用注册的权限点不支持通配（注册时由格式规则拒绝），因此这里
// 按固定代码识别，不做前缀匹配。
const IAMAdminCode = "console:admin"

// SplitCode 把一个权限码拆成 (resource, action)。动作取最后一个冒号之后，
// 其余部分整体作为资源，和 RBAC 的语义坐标保持一致。
func SplitCode(code string) (resource, action string) {
	index := strings.LastIndex(code, ":")
	if index < 0 {
		return code, ""
	}
	return code[:index], code[index+1:]
}

// Covers 报告 token 的 scope 是否覆盖一次请求的语义坐标。
//
// 注意坐标的形状：admincontract 的 Permission.Resource 本身就是完整权限码
// （如 "orders:read"），Action 是动作（"read"）。因此覆盖判定直接比较
// 权限码，不再把 resource 拆成两段——那会把 "orders:read" 误拆成
// ("orders","read") 并与调用方传入的 "orders:read" 永远不相等。
// 没有 scope 的 token 一律不覆盖（fail closed）。
func Covers(scope, resource, action string) bool {
	if resource == "" || action == "" {
		return false
	}
	for _, code := range strings.Fields(scope) {
		if code == IAMAdminCode {
			return true
		}
		if Builtins[code] {
			continue
		}
		if code == resource {
			return true
		}
	}
	return false
}

// HasBusinessScope 报告 token 是否声明了业务权限点。
//
// IAM 自己的管理面 token（console / pages-web）只带 OIDC 内建 scope，
// 它们的授权面由管理面 RBAC 表达；应用签发的 token 必然带业务 scope，
// 才需要再过一层 OAuth 授权面判定。这个区分只依据 token 自身的内容，
// 攻击者无法靠删掉 scope 来绕过（token 由 IAM 签名）。
func HasBusinessScope(scope string) bool {
	for _, code := range strings.Fields(scope) {
		if !Builtins[code] {
			return true
		}
	}
	return false
}

// Narrow 把请求 scope 缩小为主体实际拥有的权限点（交集签发）。
//
// 降级而非整体拒绝：应用多要一个主体没有的权限点时仍签发 token，
// 只是 scope claim 中被请求的未授予项消失；OIDC 内建 scope 与 IAM
// 管理权限码保留。grant 返回 true 才表示主体确实拥有该权限点。
func Narrow(scope string, grant func(string) bool) string {
	kept := []string{}
	seen := map[string]bool{}
	for _, code := range strings.Fields(scope) {
		if seen[code] {
			continue
		}
		seen[code] = true
		if Builtins[code] {
			kept = append(kept, code)
			continue
		}
		if code == IAMAdminCode || (grant != nil && grant(code)) {
			kept = append(kept, code)
		}
	}
	return strings.Join(kept, " ")
}

// BusinessCodes 返回 scope 中的能力声明；OIDC 内建 scope 只是声明，不进入
// introspect 的 permissions 字段。IAMAdminCode 是 IAM 内建能力码，保留返回。
func BusinessCodes(scope string) []string {
	codes := []string{}
	seen := map[string]bool{}
	for _, code := range strings.Fields(scope) {
		if seen[code] || Builtins[code] {
			continue
		}
		seen[code] = true
		codes = append(codes, code)
	}
	return codes
}

// HasCode 报告交集结果中是否包含某个业务权限码。
func HasCode(scope, code string) bool {
	for _, item := range strings.Fields(scope) {
		if item == code {
			return true
		}
	}
	return false
}
