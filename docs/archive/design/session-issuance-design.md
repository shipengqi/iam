> ## 归档（已落地设计稿，勿照此实现）
>
> 归档日期：2026-12-03 · 原位置：`docs/design/session-issuance-design.md`
>
> 会话签发 sessionissue 的设计稿。模块已落地，文中行号与符号可能已漂移。
>
> 当前形态以代码为准；架构现状见 `docs/ARCHITECTURE.md`。

---

# 会话签发深模块（sessionissue）

> 架构评审 round3 候选 1。对应提交 `refactor(r3-c1)`。
> 本文记录「为什么这样切、不变量是什么、测试怎么守」，不重复代码注释。

## 1. 问题：一个概念，五个实现

「凭据已校验 → 建立 SSO 会话并下发 Cookie」是一条完整的业务规则，包含六件事：

1. 租户准入（地域、状态、fail-closed）
2. SSO 是否对该租户开启
3. 会话时长取哪一份策略
4. 如何建会话
5. Cookie 带哪些属性（HttpOnly / Secure / SameSite / Path / MaxAge）
6. 失败如何映射成 400/403/503

重构前，这六件事散在五个入口里：

| 入口 | 位置 | 当时的形态 |
|---|---|---|
| 账密登录 | `handler/oidc_handler.go::ssoLogin` | 策略前置 → 解码 → Login → Create → `writeSSOSession` |
| 登录期 MFA | `handler/mfa.go::verifyMfaWithChallenge` | Consume → 租户比对 → Verify → **Admit** → SSO gate → Create → 手写 Cookie |
| Passkey | `handler/webauthn_router.go::loginFinish` | FinishLogin → **自己的 ssoConfig** → SSO gate → Create → 手写 Cookie |
| 联邦回调 | `federation/service.go::createSession` + `handler/federation_router.go::finish` | Service 内建会话（另一套错误语义）→ 手写 Cookie |
| LDAP 密码 | 同上 `PasswordLogin` | 同上 |

由此产生的具体漂移（均已复现）：

- `http.Cookie` 字面量 6 处；登出那处缺 `Secure` / `SameSite`。
- `ssoConfig` 逐字复制 2 份（oidc / webauthn）。
- 同一失败四种表达：`response.Internal`（500）、`CodeStateUnavailable`（503）、裸 error 被 `federationError` 折成 401、403。
- 顺序不一致：`ssoLogin` 先准入后验密码；`verifyMfa` 先验因子后准入。
- `writeSSOSession` 自称「Cookie 属性唯一来源」，实际只被 2/5 调用点使用。

**删除测试**：删掉其中任何一处，复杂性不是集中而是「搬家 + 复制」——说明它们承载的是同一个不变式，却没有一个 module 拥有它。

## 2. 深化后的形状

```go
issuer, err := sessionissue.New(admission, sessions) // 两依赖构造必需

ticket, err := issuer.Admit(ctx, tenantID)                  // ① 准入 + SSO 开关 + TTL
issued, err := issuer.Issue(ctx, ticket, userID, secure)    // ② 建会话 + 完整 Cookie
issued.Write(w)                                             // 交付，属性不可被改写

sessionissue.Clear(w, secure)                               // 登出
```

- **interface**：3 个方法、1 个值类型（`Ticket`）、1 个产物（`Issued`）、1 个常量（`CookieName`）。
- **depth**：背后藏着准入判定、SSO 开关、TTL 兜底、会话写入、六项 Cookie 属性、四类错误映射。
- **两个 adapter**：`TenantAdmission`（Gorm 生产 / Stub 测试）与 `sso.Store`（Redis 生产 / Memory 测试）——都是既有的真 seam，本模块只消费，不新造。

### 2.1 顺序由类型强制

`Ticket` 的字段全部私有，包外只能由 `Admit` 获得：

```go
type Ticket struct {
	tenantID string
	ttl      int
	admitted bool
}
```

`Issue` 只接受 `Ticket`。想签发就必须先准入——这条不变式从「注释里的提醒」变成「编译期约束」。零值 `Ticket` 即使被硬造出来，`admitted == false` 也会 fail-closed 拒绝。

这样做的直接收益是顺序统一：所有入口都是「先准入、后验凭据/消费一次性凭据」。`verifyMfa` 的 Admit 因此提前到 `Consume` 之前，跨区/停用 SSO 的请求不再消耗他人挑战；federation 的 Admit 提前到 `states.Take` 之前，同理不再烧 state。

**但这不等于消除了跨租户 DoS**：只要攻击者所在租户已准入，`Consume` 仍然发生在租户比对之前，被伪造 header 指向的挑战照样会被烧掉。要彻底解决得「先校验归属再消费」，那会引入 TOCTOU，仍按 `HANDOFF §4.22` 记为已知权衡。

### 2.2 为什么模块不碰 `http.ResponseWriter`

`Issue` 返回 `Issued{Cookie, Session}` 而不是自己写响应：

- Cookie 属性结构上无法漂移（`Issued.cookie` 私有，调用方只能 `issued.Write(w)`）；
- 模块本身可以纯单测，不需要 `httptest`（`Issued` 只暴露 `Write(w)` 与属性副本，调用方改不了响应）；
- `federation.Service` 这类非 handler 调用方也能复用（它只需要把 `Issued` 往上传一层）。

唯一外泄的传输事实是 `secure bool`（= `req.TLS != nil`）。这是模块无法自行得知的，显式传参比让每个调用方自己拼 Cookie 更可控。

### 2.3 错误语义

| 情形 | 返回 | 调用方动作 |
|---|---|---|
| 缺少租户 | `CodeTenantMissing` 400 | `response.Fail` 原样 |
| 跨区 / 状态不允许 | 准入模块的 403/503，**原指针透传** | 原样 |
| 租户关闭 SSO | `CodeForbidden` 403 | 原样 |
| 会话存储故障 | `CodeStateUnavailable` 503（带 reason） | 原样 |
| 未准入的 Ticket | `CodeInternal` 500 | 原样（编程错误） |

`federationError` 为此补了 `errors.As` 透传分支——此前它会把这些精确错误折成 401「未认证」。

## 3. 改动清单

新增：

- `internal/sessionissue/issue.go`（模块）
- `internal/sessionissue/stub.go`（`NewStub`：默认放行的测试 adapter，与 `tenantadmission.StubAdmission` 同定位）
- `internal/sessionissue/issue_test.go`（12 例）
- `internal/federation/admission_gate_test.go`（3 例：准入先于 state、关闭 SSO、已准入 TTL）
- `internal/handler/session_issuance_guard_test.go`（源码守卫，扫描 internal/ 全树）
- 本文

修改：

- `handler/oidc_handler.go`：`ssoLogin` 改 Admit→Login→Issue；`ssoLogout` 用 `sessionissue.Clear`；`ssoCookieName` 删除，读取改用 `sessionissue.CookieName`；`SetSSO` 增加 issuer 参数。
- `handler/mfa.go`：`verifyMfaWithChallenge` 改「准入 → 消费 → 比对 → 验因子 → 签发」。
- `handler/webauthn_router.go`：`loginFinish` 改 Admit→FinishLogin→Issue；删除自有 `ssoConfig`、`configs`、`admission`、`SetAdmission`。
- `handler/federation_router.go`：用 `issued.Write`；`federationError` 加 `errors.As`。
- `federation/service.go`：删 `sessions`/`admission` 字段、`SetAdmission`、`createSession`；构造参数改 `*sessionissue.Issuer`；`Callback`/`PasswordLogin` 返回 `sessionissue.Issued`。
- `handler/router.go`：`SetMFAChallengeLogin(challenges, issuer)`。
- `cmd/auth-service/main.go`：构造一次 `sessionIss`，注入四处；构造失败即退出。
- 删除 `handler/session_cookie.go`。

## 4. 不变量（守卫与用例）

| 不变量 | 守护方式 |
|---|---|
| 五入口共用同一签发实现 | `main_wiring_test`：`sessionissue.New(` 全仓出现 1 次 + 四入口片段 + 禁止 `NewStub` |
| handler 不得自建 Cookie / 建会话 | `session_issuance_guard_test`：源码扫描 `http.Cookie{` 与 `sessions.Create` |
| 准入拒绝原样上抛 | `TestAdmitPassesThroughAdmissionError`（指针相等断言） |
| 关闭 SSO 不建会话 | `TestAdmitRejectsTenantWithSSODisabled`（`creates == 0`） |
| 未准入不得签发 | `TestIssueRequiresAdmittedTicket` |
| TTL 取已准入策略而非默认值 | `TestIssueUsesAdmittedTTLAndCookieAttributes`（900s 断言） |
| Cookie 六项属性 | 同上 + `TestClearCookieMatchesIssueAttributes`（走 `sessionissue.Clear` + 解析 Set-Cookie） |
| 存储故障 = 503（且不泄露内网错误原文） | `TestIssueMapsStoreFailureTo503` |
| 准入 503 同样原样透传 | `TestAdmitPassesThroughUnavailable` |
| 准入拒绝时 state 未被消费 | `TestFederationCallbackAdmissionDeniedBeforeStateTake` |
| Cookie 属性不可被调用方改写 | `TestIssuedCookieIsCopy` |

变异验证（逐字节恢复）：

- 把 `if !ticket.admitted` 改成 `if false` → `TestIssueRequiresAdmittedTicket` 失败。
- 把 Cookie `MaxAge` 改成 0 → Cookie 属性用例与清除 Cookie 用例同时失败。

## 5. 未纳入本轮

- `OIDCRouter.ssoConfig` 与其 `configs` 兼容层（仅 `authorize` 静默认证使用）→ 候选 2「准入 seam 去可选化」一并删除。
- 登录失败计数（MFA / passkey / federation / LDAP 全无）→ 需先定 lockout key 语义与策略来源，单列。
- `needs_mfa` 的错误信号仍是 `*APIError` 控制流（未改封闭结果类型）→ 会影响 sdk-js/sdk-react 与六页，另开。
