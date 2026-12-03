> ## 归档（已落地设计稿，勿照此实现）
>
> 归档日期：2026-12-03 · 原位置：`docs/design/needs-mfa-design.md`
>
> 登录阶段强制 MFA 的设计稿。mfachallenge / pending / Mfa.tsx 均已落地；文中部分流程描述已被后续实现取代。
>
> 当前形态以代码为准；架构现状见 `docs/ARCHITECTURE.md`。

---

# needs_mfa 登录阶段强制 MFA 端到端设计

> **后续变更（2026-11-29）**：本文提到的 `handler/session_cookie.go::writeSSOSession` 已删除，Cookie 属性与
> 会话签发上移到 `internal/sessionissue`（见 HANDOFF §4.23 / `docs/session-issuance-design.md`）。
> 本文其余内容作为该轮设计的历史记录保留。

> 架构师：高见远（Gao） · 语言：简体中文 · 状态：设计稿，待工程师实现
> 适用仓库：`D:/Code/projects/iam`（Go 多模块 `go.work`，10 个模块 + pnpm 前端 workspace）
>
> **用户已拍板协议（不可更改）**
> 1. 密码正确但需强制 MFA 时，`AuthUsecase.Login` / `ssoLogin` 返回**错误** `IAMError{code:"NEEDS_MFA", details:{mfa_token, expires_in:300}}`（HTTP 错误码语义，**不是 200**）。
> 2. 字段名 `mfa_token`；`expires_in` 为**相对秒数 300**（非绝对时间戳）。
> 3. `POST /api/v1/auth/mfa/verify` 接受可选 `mfa_token` 与 `code` 并列；有 SSO Session 走现有 Cookie 身份（step-up 语义不变），无 Session 必须凭 `mfa_token` 定位待验证用户。
> 4. 成功后**原子消费** `mfa_token`（一次性，防重放）+ **建立 SSO Session**；前端再调 `authorizeURL()` 走授权码流程。
>
> **本轮约束**：开发阶段不做旧代码兼容；沿用现有依赖，不引入新框架；C1（tenantadmission）核心、C2（onetime）、C3（credentialrevocation）、C6（db.Query）既有不变量不得破坏。

---

## 0. 事实基线（逐行核对，不凭空假设）

| 材料 | 核对到的事实 |
|---|---|
| `codebase-design/SKILL.md` + `DEEPENING.md` | deep module = 小 interface + 大行为；interface 含不变量/顺序/错误模式；**一个 adapter 是假 seam，两个才是真 seam**；删除测试验证 seam；replace-don't-layer；内部 seam 不暴露到外部 interface；设计两次后再定稿 |
| `usecase/auth_usecase.go:107-179` | `Login` 校验账密后返回 `LoginResult{User, NeedsRehash}`；L113-117 经 `configFor(ctx)` 拿到已准入的 `domain.TenantConfig`；**不签发 token**；密码成功后 L173 清失败计数 |
| `usecase/auth_usecase.go:89-104` | `LoginInput{Identifier,Password,CaptchaID,Mode,Ans,X,Y}`；`LoginResult{User,NeedsRehash}` |
| `domain/entity.go:56` | `User.MFAEnabled bool` 存在（WebAuthn 注册时置 true，见 HANDOFF §4.7；TOTP enroll 目前**不**置位） |
| `domain/tenant_config.go:14,55` | `AuthPolicy.RequireMFA bool`（租户级强制 MFA，默认 false）；`public_router.go:127` 已对前端暴露 `require_mfa` |
| `handler/oidc_handler.go:124-170` | `ssoLogin` 调 `r.auth.Login` → 成功后 `sessions.Create` → 下发 `iam_sso` Cookie（`HttpOnly`,`Secure iff TLS`,`SameSite=Lax`,`MaxAge=SSOSessionTTL`）；失败 `response.Fail` 直接透传错误（NEEDS_MFA 会自然阻断建会话） |
| `handler/oidc_handler.go:327-335` | `authorize` 无会话时回退账密会调 `auth.Login`，NEEDS_MFA 会以 JSON 错误返回（fail-closed，见 §5 UNCLEAR） |
| `handler/mfa.go:46-77` | `verifyMfa` 先 `Resolve(SubjectSessionOnly)`（**强制 Cookie**）→ decode `{code}` → `mfa.Verify` → `{verified:true}` |
| `handler/mfa.go:34-43` | `mfaError`：`ErrNotEnrolled`→404、`ErrInvalidCode`→400、其它→500 |
| `handler/requestsubject.go:31-38,68-84` | `SubjectPolicy` 只有 `SubjectSessionOnly` / `SubjectSessionOrBearer`；`Subject{tenantID,userID,trust}` |
| `handler/router.go:19-36` | `Router` 有 `mfa`/`mfaSubject` 注入点（`SetMFA`），**无 sessions/admission 注入** |
| `sso/session.go:31-39,59-75` | `Store.Create(ctx,tenantID,userID,ttl) (*Session,error)`；Redis / Memory 两个 adapter |
| `mfa/totp.go:71-95` | `Manager.Verify(ctx,tenantID,userID,code)` 校验 TOTP 或原子消费恢复码；密钥/恢复码按 tenant+user 定位 |
| `onetime/onetime.go:24-84` | `Credential.Issue/Take`，四态 `Outcome{Consumed,NotFound,Conflict,Unavailable}`；`Digest()` 提供 SHA-256 hex |
| `oidc/code_store.go:17-85` | **要照抄的 adapter 范式**：薄壳持有 `onetime.Credential`；`NewCodeStore(cred)` / `NewRedisCodeStore(rdb)` / `NewMemoryCodeStore()`；四态映射 `ErrCodeNotFound` / 503 `*APIError` |
| `response/response.go:32-91` | `APIError{HTTPStatus,Code,Message,Details,Cause}` + `Unwrap`；`Fail` 用 `err.(*APIError)` **精确断言**；错误码经 `errorStatus` 映射到状态码 |
| `sdk-js/src/envelope.ts:5-16,28-43` | `IAMError(message,code)` **无 details**；`requestEnvelope` 在 `!ok` 时丢弃 `body.error.details` |
| `sdk-js/src/index.ts:124-141,165-170` | `login` 返回 `{user_id}`；`verifyMfa(code,_recovery=false)` 只传 `{code}` |
| `sdk-react/src/sdk-operations.ts:16-31,47-62,97-103` | `readChallenge` 读 `challenge_token??token??challengeToken`；`normalizeLogin` 认 `NEEDS_MFA`/`AUTH_NEEDS_MFA`；`verifyMfa` TODO 未传 token |
| `sdk-react/src/auth-transaction.ts:118-127,187-193` | `challengeOf` 从结果取 `{token,expiresAt,origin}`；mfa 分支 `ops.verifyMfa(code, state.challenge.token)` → 清 challenge → `authorize()`。**本轮不动** |
| `sdk-react/src/ports.ts:29-34,68` | `MfaChallenge{token,expiresAt?,origin:"login"\|"ssoLogin"}`；`ChallengeOrVoid` TODO 注释 |
| `HANDOFF.md:451-460` | `needs_mfa 待确认清单`：前端状态机已就绪，后端零实现；用户已按清单拍板（见文首协议） |
| `ARCHITECTURE.md:194-222,416-420,481` | §6.3 策略内存化尚未接入生产（鉴权仍 DB 直读）；§6.4 Session/一次性凭据存 Redis；强制 MFA 粒度定稿「租户级 + 组织级」 |

---

## 1. 设计两次（Design It Twice）

### 1.1 自然设计（第一版）

- 在 `verifyMfa` handler 里直接 `rdb.GetDel("iam:mfa:challenge:"+token)` → 解 JSON → 判断租户 → 调 `mfa.Verify` → 建 Session。
- 在 `Login` 里直接生成 token、`rdb.Set(key, ..., 300s)`、拼 `NEEDS_MFA` 错误。
- `sdk-react` 的 `sdk-operations.ts` 直接读 `details.mfa_token` 并把 token 传给 `client.verifyMfa`。

**问题**：原子消费、TTL、key 格式、四态错误映射在两处重复；Redis 错误被吞成「挑战无效」就会降级放行；key 里放租户导致 `Consume(token)` 无法独立定位；`IAMError` 不带 details 导致 adapter 读不到 token；`origin` 同时存在前端与后端两个真相源。

### 1.2 深化后（最终设计）

| 深化动作 | 收益（消除的调用方知识/分支） |
|---|---|
| **新建 `mfachallenge` 深模块**，内部持有 `onetime.Credential`，只暴露 `Issue`/`Consume` 两个方法 | key 格式、随机 token 生成、300s TTL、GETDEL 原子性、四态→503 映射全部内聚；handler/usecase 不再碰 Redis，也不再自己判「冲突 vs 不存在」 |
| **不重造 backend**，复用 `onetime.Credential`（C2） | 与 `oidc/code_store.go`、`mfa/redis_secret_store.go` 同构；并发一次性已有 C-01~C-10 契约守护 |
| **`Consume` 返回 `Challenge` 值对象**（而非三个裸 string） | 调用方少接两个返回值；租户/用户绑定作为一个不可拆的单元传递 |
| **后端不存 `origin`** | 状态机已从 `intent.sso` 自己设置 `MfaChallenge.origin`；后端再存一份就是第二真相源，且要往 `LoginInput` 加字段。最终 `Issue(ctx,tenantID,userID)` / `Consume(ctx,token)` |
| **前端把纯归一化函数抽成 `challenge-normalizer.ts`**（零运行时 import） | 可直接 `node --test`，不必解析 `@iam/sdk-js` workspace 别名；`sdk-operations.ts` 退成薄 adapter |
| **`IAMError` 泛型携带 `details`** | 不做 NEEDS_MFA 特判，所有错误都保留 `error.details`，未来其它 code 可直接复用 |
| **`expires_in` 不写入 `expiresAt`** | 状态机根本不读 `expiresAt`；避免把相对秒数当绝对秒数透传造成语义污染（若要倒计时 UI，另做显式换算） |
| **共享 `writeSSOSession` helper** | `ssoLogin` 与 `verifyMfa` 的 Cookie 属性不再两处漂移 |

> **对 team lead 建议签名的偏离说明**：建议的 `Issue(ctx,tenantID,userID,origin)` / `Consume(ctx,token)(tenantID,userID,origin,err)` 中的 `origin` 被刻意去掉（理由见上表）。若审计确实需要服务端记录来源，可在 `Challenge` 值对象里加 `Origin string` 字段（不改方法数量），由 `LoginInput.Origin` 传入——列为 §5 UNCLEAR，供 team lead 覆盖。

---

## 2. 模块边界与依赖（与 C1/C2/C3/C6 的关系）

```
                 ┌───────────────────────────────────────────┐
                 │ C1 tenantadmission（读侧准入 gate）       │
                 │ Admit(ctx,tenantID)->*Admission            │  fail-closed 403/503
                 └────────────────┬──────────────────────────┘
                                  │ Login 已在 configFor 前调用；verify 建会话前再读策略
                                  │ 不修改 C1 任何文件（核心零差异）
                 ┌────────────────┴──────────────────────────┐
                 │ 本轮新增 mfachallenge（领域深模块）        │
                 │ Issue / Consume -> Challenge / 精确错误     │
                 │ 内部持有 onetime.Credential（唯一 seam）   │
                 └────────────────┬──────────────────────────┘
                                  │ 复用，不重造
                 ┌────────────────┴──────────────────────────┐
                 │ C2 onetime（四态原子消费 + 契约测试）      │
                 │ Backend adapters: Redis / Memory / Conflict│
                 └────────────────┬──────────────────────────┘
                                  │ 与 C3 无交叉（挑战非 token，无需撤销）
                 ┌────────────────┴──────────────────────────┐
                 │ sso.Store（会话创建/ Cookie）/ mfa.Manager  │
                 └───────────────────────────────────────────┘
```

- **C1**：`Login` 的 `configFor` 已是唯一租户配置入口；本轮只**多读一个** `cfg.Auth.RequireMFA` 字段，不改 `Admit`/TTL/version/503 语义。`verifyMfa` 用 header 租户调用准入取 SSO 策略，跨区/不可用原样上抛。
- **C2**：`mfachallenge` 是 `onetime.Credential` 的**领域 adapter**（与 `oidc.RedisCodeStore` 同级），绝不自行拼 Redis key、不自行 `GETDEL`、不自行重试；新增领域契约测试复用 `onetime` 的四态语义。
- **C3**：MFA 挑战是**登录前置凭据**，不是 token/session，不进入 `credentialrevocation`；验证成功后新建的 session 仍可被 C3 的登出/改密撤销链路覆盖。无循环依赖、无第二真相源。
- **C6**：本轮所有存储走 Redis（`onetime.RedisBackend`）与 `sso.Store`，不碰 DB 查询；`tenantadmission/gorm_source.go` 的 `QueryTenant` 用法不变。

---

## Part A · 系统设计

### 3. 实现方案（Implementation Approach）

**核心技术难点**
1. **挑战令牌的一次性与防重放**：必须是「先原子消费、再校验」，且消费失败（不存在/冲突/存储不可用）不能泄漏用户存在性、不能降级放行 → 用 C2 的四态封装。
2. **身份来源二选一**：`mfa_token` 路径（无 Session）与 Cookie 路径（step-up）必须在同一个 handler 里清晰分流，且不得互相污染。
3. **错误码跨层贯通**：Go `*APIError` → HTTP Envelope `{success:false,error:{code,message,details}}` → `IAMError(code, details)` → adapter → 状态机 `mfa-required`。任何一层丢 `code` 或 `details` 都会断链。
4. **不破坏既有测试**：`NewAuthUsecase` / `NewRouter` 的所有现调用点必须继续可用 → 新依赖用 `SetXxx` 可选注入（生产 main.go 必注入 + 装配断言守护）。

**框架/库选择**：不新增依赖。Go 侧复用 `crypto/rand`+`encoding/base64`（token 生成）、`response`（错误）、`onetime`（原子消费）、`sso`（会话）、`mfa`（因子校验）、`tenantadmission`（策略）；TS 侧复用 `fetch`/`Error` 与 Node 内置 `node --test`。

**架构模式**：领域深模块（mfachallenge）+ Ports & Adapters（Go 的 Credential/Store；TS 的 AuthOperations/IAMClient）+ 单一前端状态机（`AuthTransaction`，本轮不动）。

### 4. 文件清单（相对路径）

| # | 路径 | 动作 | 说明 |
|---|---|---|---|
| 1 | `packages/go/platform/response/response.go` | 修改 | 新增 `CodeNeedsMFA = "NEEDS_MFA"` 与 `errorStatus[CodeNeedsMFA]=401` |
| 2 | `apps/auth-service/internal/mfachallenge/challenge.go` | **新增** | `Challenge` 值对象、`Store` seam、`service`、`New/NewRedisStore/NewMemoryStore`、`ErrInvalidChallenge`、`ExpiresInSeconds=300` |
| 3 | `apps/auth-service/internal/mfachallenge/contracttest.go` | **新增** | `RunChallengeContract`：跨 adapter 领域契约 C-01~C-08 |
| 4 | `apps/auth-service/internal/mfachallenge/challenge_test.go` | **新增** | Memory 全跑；Redis 用 `TEST_REDIS_ADDR` 控制（缺省跳过） |
| 5 | `apps/auth-service/internal/usecase/auth_usecase.go` | 修改 | `challenges` 依赖 + `SetChallengeStore`；密码成功后 MFA 判定与 NEEDS_MFA 返回 |
| 6 | `apps/auth-service/internal/usecase/auth_usecase_test.go` | 修改 | 注入内存挑战 store；新增 MFA 判定用例 |
| 7 | `apps/auth-service/internal/usecase/needs_mfa_usecase_test.go` | **新增** | NEEDS_MFA 内容、无 token/会话副作用、挑战存储不可用→503 |
| 8 | `apps/auth-service/internal/handler/router.go` | 修改 | `Router` 增 `challenges`/`sessions`/`admission` 字段与 `SetMFAChallengeLogin` |
| 9 | `apps/auth-service/internal/handler/mfa.go` | 修改 | `verifyMfa` 解码 `{code,mfa_token?}`、双身份来源、成功后建会话 |
| 10 | `apps/auth-service/internal/handler/session_cookie.go` | **新增** | `writeSSOSession` 共享 helper（Cookie 属性单一来源） |
| 11 | `apps/auth-service/internal/handler/oidc_handler.go` | 修改(小) | `ssoLogin` 改用 `writeSSOSession`（行为不变） |
| 12 | `apps/auth-service/internal/handler/needs_mfa_handler_test.go` | **新增** | 端到端 HTTP：挑战→verify→Cookie→authorize；重放/跨租户/503 |
| 13 | `apps/auth-service/cmd/auth-service/main.go` | 修改 | 装配 `mfachallenge.NewRedisStore(rdb)` → `authUC.SetChallengeStore` → `authRouter.SetMFAChallengeLogin` |
| 14 | `apps/auth-service/cmd/auth-service/main_wiring_test.go` | **新增** | 源码级装配断言（防生产退回内存/漏注入） |
| 15 | `packages/sdk-js/src/envelope.ts` | 修改 | `IAMError` 增 `details?: unknown`；`requestEnvelope` 透传 `error.details` |
| 16 | `packages/sdk-js/src/index.ts` | 修改 | `verifyMfa(code, mfaToken?)` 请求体带 `mfa_token`；移除 `_recovery` |
| 17 | `packages/sdk-js/src/envelope.test.ts` | **新增** | `node --test`：IAMError 携带 details、204、非 ok 抛错 |
| 18 | `packages/sdk-js/package.json` | 修改 | 增 `"test": "node --test src/*.test.ts"` |
| 19 | `packages/sdk-react/src/challenge-normalizer.ts` | **新增** | 纯归一化：`readChallenge`、`errorCode`、`errorDetails`、`normalizeLogin`（零运行时 import） |
| 20 | `packages/sdk-react/src/challenge-normalizer.test.ts` | **新增** | 读 `details.mfa_token`、忽略旧字段名、`NEEDS_MFA` 分支、非对象防御 |
| 21 | `packages/sdk-react/src/sdk-operations.ts` | 修改 | 删 TODO 与本地重复 helper，改调 normalizer；`verifyMfa` 传 `mfa_token` |
| 22 | `packages/sdk-react/src/ports.ts` | 修改(注释) | 更新 `ChallengeOrVoid` TODO 注释为「协议已定稿」；类型不变 |
| 23 | `docs/HANDOFF.md` | 修改(可选) | §4.22 待确认清单标记完成；指向本文档 |

> **删除清单**：无文件删除。删除的是代码：`sdk-operations.ts` 的 3 处 TODO 与本地 helper、`ports.ts` 的 TODO 注释、`challenge_token/token/challengeToken/AUTH_NEEDS_MFA` 旧别名读取、`verifyMfa` 的 `_recovery` 占位参数。

### 5. 数据结构与接口（Data Structures and Interfaces）

#### 5.1 Go：`response` 新增

```go
// packages/go/platform/response/response.go
const (
    // CodeNeedsMFA 表示密码正确但需第二因子完成认证（登录阶段挑战）。
    // 语义属认证未完成，故映射 401 而非 403。
    CodeNeedsMFA = "NEEDS_MFA"
)
// errorStatus 增加： CodeNeedsMFA: http.StatusUnauthorized
```

> 用 `response.NewAPIError(response.CodeNeedsMFA, "MFA verification required", map[string]any{
//   "mfa_token": token, "expires_in": mfachallenge.ExpiresInSeconds,
// })` 构造；`Fail` 的精确 `*APIError` 断言天然成立（不包装 `%w`）。

#### 5.2 Go：`mfachallenge` 深模块（唯一新增 seam）

```go
// apps/auth-service/internal/mfachallenge/challenge.go
package mfachallenge

const (
    ExpiresInSeconds = 300
    TTL              = ExpiresInSeconds * time.Second
)

var ErrInvalidChallenge = errors.New("mfachallenge: invalid or expired challenge")

// Challenge 是令牌载荷；tenantID 由服务端写入，调用方不得信任客户端 header 覆盖。
type Challenge struct {
    TenantID string `json:"tenant_id"`
    UserID   string `json:"user_id"`
}

// Store 是本模块的唯一外部 seam。
// 契约：
//  1. Issue 生成 32 字节随机 token（base64url），以 Digest(token) 为 key，
//     写入 Challenge 并设 300s TTL；存储失败返回精确 *APIError(STATE_UNAVAILABLE,503)。
//  2. Consume 原子「取回并删除」；NotFound → ErrInvalidChallenge（业务错误，Err 为 nil 语义）；
//     Conflict/Unavailable → 精确 *APIError(STATE_UNAVAILABLE,503)，绝不降级为无效挑战。
//  3. 调用方不得自行拼 key / GETDEL / 重试 / 判过期（全在 module + onetime 内部）。
type Store interface {
    Issue(ctx context.Context, tenantID, userID string) (token string, err error)
    Consume(ctx context.Context, token string) (Challenge, error)
}

type service struct{ cred onetime.Credential } // cred 是内部 seam，不外露

func New(cred onetime.Credential) Store                    // 规范构造：可注入任意 Credential
func NewRedisStore(rdb *redis.Client) Store               // 生产 adapter：onetime.New(RedisBackend,...)
func NewMemoryStore() Store                               // 测试 adapter：onetime.New(MemoryBackend,...)
```

四态映射（在 `service.Consume` 内，照抄 `oidc/code_store.go:66-82`）：

```go
switch r := s.cred.Take(ctx, key(token), &out); r.Outcome {
case onetime.OutcomeConsumed:   return out, nil
case onetime.OutcomeNotFound:   return Challenge{}, ErrInvalidChallenge
case onetime.OutcomeConflict, onetime.OutcomeUnavailable:
    return Challenge{}, response.NewAPIError(response.CodeStateUnavailable,
        "MFA challenge store temporarily unavailable",
        map[string]any{"outcome": r.Outcome.String(), "reason": errText(r.Err)})
default:
    return Challenge{}, response.NewAPIError(response.CodeStateUnavailable,
        "unknown credential outcome", nil)
}
```

#### 5.3 Go：`AuthUsecase` 与 handler 扩展

```go
// usecase/auth_usecase.go
type AuthUsecase struct {
    // ...既有字段不变...
    challenges mfachallenge.Store // 可选注入；未注入时跳过 MFA 判定（兼容既有单测）
}
func (u *AuthUsecase) SetChallengeStore(s mfachallenge.Store) { u.challenges = s }

// Login 内（密码成功后、清失败计数前）：
//   if u.challenges != nil && (user.MFAEnabled || cfg.Auth.RequireMFA) {
//       token, err := u.challenges.Issue(ctx, tenantID(ctx), user.ID)
//       if err != nil { return nil, err }            // 503，fail-closed，不返回 LoginResult
//       return nil, response.NewAPIError(CodeNeedsMFA, "MFA verification required",
//           map[string]any{"mfa_token": token, "expires_in": mfachallenge.ExpiresInSeconds})
//   }
//   ——绝不签发 access/refresh token，不保存 refresh token，不下发 Cookie，不清 lockout 成功态之外的状态。

// handler/router.go
func (r *Router) SetMFAChallengeLogin(c mfachallenge.Store, s sso.Store, a tenantadmission.TenantAdmission)
```

`verifyMfa` 决策表（`handler/mfa.go`）：

| 条件 | 身份来源 | 动作 | 成功响应 |
|---|---|---|---|
| `mfa_token` 非空 | `Consume(token)` → `Challenge`（并校验 `Challenge.TenantID == headerTenant`） | `mfa.Verify(ctx, tenantID, userID, code)` → 建会话 + Cookie | `{verified:true, user_id, expires_at}` |
| `mfa_token` 空 | `Resolve(req, SubjectSessionOnly)`（既有 step-up） | `mfa.Verify(...)`（**不新建会话**） | `{verified:true}`（保持旧形态） |

错误映射新增：`ErrInvalidChallenge` → `401 NEEDS_MFA` 消息的变体（`INVALID_MFA_CHALLENGE`，统一文案 "invalid or expired MFA challenge"，不泄漏账号存在性）；`*APIError(503)` 原样透传。

#### 5.4 TypeScript：SDK 层

```ts
// sdk-js/src/envelope.ts
export class IAMError extends Error {
  constructor(message: string, readonly code: string, readonly details?: unknown) {
    super(message); this.name = "IAMError";
  }
}
// requestEnvelope: throw new IAMError(msg, body.error?.code || "REQUEST_FAILED", body.error?.details)

// sdk-js/src/index.ts
verifyMfa(code: string, mfaToken?: string): Promise<{ verified: boolean }> {
  return this.request("/api/v1/auth/mfa/verify", {
    method: "POST",
    body: JSON.stringify({ code, ...(mfaToken ? { mfa_token: mfaToken } : {}) }),
  });
}

// sdk-react/src/challenge-normalizer.ts（零运行时 import）
export function readChallenge(value: unknown): ChallengeOrVoid            // 读 details.mfa_token
export function errorCode(error: unknown): string                          // 仅认 "NEEDS_MFA"
export function errorDetails(error: unknown): Record<string, unknown> | null
export function normalizeLogin(call: () => Promise<unknown>): Promise<ChallengeOrVoid>

// sdk-react/src/sdk-operations.ts（薄 adapter）
verifyMfa: async (code, challengeToken) => { await client.verifyMfa(code, challengeToken); }
```

#### 5.5 Mermaid 类图

```mermaid
classDiagram
    class AuthUsecase {
        -UserReader reader
        -TenantAdmission admission
        -mfachallenge.Store challenges
        +SetChallengeStore(s Store)
        +Login(ctx, LoginInput) LoginResult
    }
    class LoginInput {
        +string Identifier
        +string Password
    }
    class LoginResult {
        +User User
        +bool NeedsRehash
    }
    class mfachallenge_Store {
        <<interface>>
        +Issue(ctx, tenantID, userID) string
        +Consume(ctx, token) Challenge
    }
    class Challenge {
        +string TenantID
        +string UserID
    }
    class mfachallenge_service {
        -onetime.Credential cred
        +Issue(ctx, tenantID, userID) string
        +Consume(ctx, token) Challenge
    }
    class onetime_Credential {
        <<interface>>
        +Issue(ctx, key, value, ttl) error
        +Take(ctx, key, out) Result
    }
    class Result {
        +Outcome Outcome
        +error Err
    }
    class APIError {
        +int HTTPStatus
        +string Code
        +string Message
        +any Details
        +error Cause
        +Unwrap() error
    }
    class Router {
        +SetMFA(v, subject)
        +SetMFAChallengeLogin(c, s, a)
        +verifyMfa(c)
    }
    class mfa_Manager {
        +Verify(ctx, tenantID, userID, code) error
    }
    class sso_Store {
        <<interface>>
        +Create(ctx, tenantID, userID, ttl) Session
    }
    class tenantadmission_TenantAdmission {
        <<interface>>
        +Admit(ctx, tenantID) Admission
    }
    class IAMError {
        +string code
        +unknown details
    }
    class AuthTransaction {
        +submit(intent) AuthResult
        -state Challenge
    }
    class ChallengeNormalizer {
        +readChallenge(value) ChallengeOrVoid
        +normalizeLogin(call) ChallengeOrVoid
    }
    class SdkAuthOperations {
        +login(input) ChallengeOrVoid
        +verifyMfa(code, challengeToken)
    }

    AuthUsecase ..> LoginInput : uses
    AuthUsecase ..> LoginResult : returns
    AuthUsecase --> mfachallenge_Store : optional dep
    mfachallenge_Store <|.. mfachallenge_service : implements
    mfachallenge_service --> onetime_Credential : holds (internal seam)
    onetime_Credential ..> Result : Take returns
    mfachallenge_service ..> Challenge : returns
    mfachallenge_service ..> APIError : 503 on Conflict/Unavailable
    AuthUsecase ..> APIError : NEEDS_MFA
    Router --> mfachallenge_Store : consumes
    Router --> mfa_Manager : verifies
    Router --> sso_Store : creates session
    Router --> tenantadmission_TenantAdmission : policy
    SdkAuthOperations --> ChallengeNormalizer : uses
    SdkAuthOperations --> IAMError : catches code NEEDS_MFA
    AuthTransaction --> SdkAuthOperations : via AuthOperations port
    AuthTransaction ..> Challenge : holds token
```

### 6. 程序调用流（Program Call Flow）

#### 6.1 主时序：Login → NEEDS_MFA → verify → Session → authorize

```mermaid
sequenceDiagram
    participant FE as 前端 IamProvider/AuthTransaction
    participant SDK as @iam/sdk-js IAMClient
    participant H as auth Router / OIDCRouter
    participant UC as AuthUsecase
    participant AD as tenantadmission
    participant CH as mfachallenge.Store
    participant OT as onetime.Credential
    participant MFA as mfa.Manager
    participant SS as sso.Store
    participant OP as /oauth2/authorize

    FE->>SDK: login({identifier,password}) 或 ssoLogin(...)
    SDK->>H: POST /api/v1/auth/login 或 /api/v1/sso/login
    H->>UC: Login(ctx, LoginInput)
    UC->>AD: Admit(ctx, tenantID) (configFor)
    AD-->>UC: Admission.Config()
    UC->>UC: bcrypt 校验 + 锁定/验证码检查（既有）
    alt user.MFAEnabled 或 cfg.Auth.RequireMFA
        UC->>CH: Issue(ctx, tenantID, userID)
        CH->>OT: Issue(ctx, key(Digest(token)), Challenge, 300s)
        OT-->>CH: ok / 503 APIError
        CH-->>UC: mfa_token / 503
        UC-->>H: *APIError{Code:NEEDS_MFA, Details:{mfa_token,expires_in:300}}
        H-->>SDK: 401 Envelope{error:{code,message,details}}
        SDK-->>FE: throw IAMError(code="NEEDS_MFA", details)
        FE->>FE: normalizeLogin 读 details.mfa_token → challengeOf → navigate("mfa")
    else 不需要 MFA
        UC-->>H: LoginResult
        H-->>SDK: 200 {user_id,...}（ssoLogin 另建会话+Cookie）
        SDK-->>FE: resolve → authorize()
    end

    FE->>SDK: submit({kind:"mfa",code})（token 取自 state.challenge，页面不接触）
    SDK->>H: POST /api/v1/auth/mfa/verify {code, mfa_token}
    H->>CH: Consume(ctx, mfa_token)  [先消费，防重放]
    CH->>OT: Take(ctx, key, &Challenge)  [GETDEL 原子]
    OT-->>CH: Consumed / NotFound / Conflict / Unavailable
    alt Consumed 且 Challenge.TenantID == headerTenant
        H->>MFA: Verify(ctx, tenantID, userID, code)
        MFA-->>H: nil / ErrNotEnrolled / ErrInvalidCode / 503
        alt 校验通过
            H->>AD: Admit(ctx, tenantID) 取 SSOSessionTTL
            H->>SS: Create(ctx, tenantID, userID, ttl)
            SS-->>H: Session
            H-->>SDK: 200 {verified:true,user_id,expires_at} + Set-Cookie iam_sso
            SDK-->>FE: resolve → 清 challenge → authorize()
            FE->>OP: authorizeURL()（带 iam_sso Cookie）
            OP->>SS: Get(session) → 静默认证签发 code
            OP-->>FE: 302 → redirect_uri?code=...
        else 校验失败/存储不可用
            H-->>SDK: 400/404/503 Envelope（挑战已消费，需重新登录）
            SDK-->>FE: throw IAMError → failed
        end
    else NotFound / 冲突 / 存储不可用 / 租户不匹配
        H-->>SDK: 401 INVALID_MFA_CHALLENGE 或 503 STATE_UNAVAILABLE
        SDK-->>FE: throw IAMError → failed（不泄漏用户是否存在）
    end
```

#### 6.2 step-up 分支（不变）

```mermaid
sequenceDiagram
    participant FE as 前端（已登录态）
    participant H as auth Router.verifyMfa
    participant SR as SubjectResolver
    participant SS as sso.Store
    participant MFA as mfa.Manager

    FE->>H: POST /api/v1/auth/mfa/verify {code}（无 mfa_token）
    H->>SR: Resolve(req, SubjectSessionOnly)
    SR->>SS: Get(tenantID, iam_sso cookie)
    SS-->>SR: Session.UserID 或 401
    SR-->>H: Subject{tenantID,userID} 或 APIError
    H->>MFA: Verify(ctx, tenantID, userID, code)
    MFA-->>H: nil / 错误
    H-->>FE: 200 {verified:true} / 400/404/503
    Note over H: 不新建会话、不消费任何 token
```

### 7. Anything UNCLEAR（含假设与待确认）

1. **强制 MFA 触发条件**：最终采用 `user.MFAEnabled || cfg.Auth.RequireMFA`。
   - 假设：`users.mfa_enabled` 只有 WebAuthn 注册会置位，TOTP `enroll` 目前不置位；因此 TOTP-only 用户靠 `RequireMFA` 覆盖。
   - **未覆盖缺口**：`RequireMFA=true` 且用户**未绑定任何因子**时，仍会返回 NEEDS_MFA，随后 `mfa.Verify` 返回 `ErrNotEnrolled`（404）。 enrolment 又要求有效 SSO Session → 首登死锁。建议后续补：允许 `/mfa/enroll` 接受 `mfa_token` 作为第二信任来源，或管理端预置因子。**本轮按 fail-closed 拒绝，不降级放行。**
2. **HTTP 状态码**：建议 `NEEDS_MFA → 401`（认证未完成，非授权拒绝）。若网关对 401 有特殊处理（如弹 Basic 认证框），可改 403；需 team lead 确认。因响应体无 `WWW-Authenticate`，浏览器不会弹原生框。
3. **`origin` 是否服务端记录**：本轮去掉（前端状态机自持）。若审计需要，在 `Challenge` 加 `Origin string` + `LoginInput.Origin`。
4. **`expires_in` 呈现**：本轮 adapter 忽略它（只校验 `mfa_token` 非空）。TTL 由服务端 300s 权威执行；若要 MFA 页倒计时，需显式 `expiresAt = nowSeconds + expires_in` 并加时钟注入以便测试。
5. **`authorize` 回退账密路径**（`oidc_handler.go:327`）：直接带 identifier/password 调 `/oauth2/authorize` 的 MFA 用户现在会收到 401 JSON（而非 302）。这是 fail-closed 的预期副作用；主流程（先登录/MFA 建立会话再 authorizeURL）不受影响。
6. **SSO 关闭时的会话建立**：`verifyMfa` 的 mfa_token 分支遵循 `ssoLogin` 惯例——检查 `AuthPolicy.SSOEnabled`，关闭时 fail-closed 返回 403。若产品要求 SSO 关闭也支持 MFA 登录，需另设计会话策略。
7. **一致性风险**：`mfaError` 把未知错误映射为 500；挑战消费的 503 必须**在调 `mfa.Verify` 之前**透传，避免被 `mfaError` 吞成 500。实现时 `return response.Fail(w, err)` 需直接透传 `*APIError`。
8. **并发/性能**：未实测真实 Redis `GETDEL`（本机无 redis-server），沿用 C2 既有结论（装配 + key 名实证）；挑战 key 不进 DB，无 C6 影响。

---

## Part B · 任务分解

### 8. Required Packages（无新增依赖）

```
- （Go）沿用：gin-gonic/gin, redis/go-redis/v9, golang.org/x/crypto/bcrypt, pquerna/otp
- （Go 内部）platform/response, apps/auth-service/internal/{onetime,sso,mfa,tenantadmission,usecase,handler}
- （TS）沿用：typescript ^7.0.0, react ^19.0.0（peer）, Node ≥22 内置 node --test
- 新增第三方包：无
```

### 9. 任务列表（按依赖排序，共 5 个）

#### T01 · 协议基座与挑战深模块（基础设施）`P0`
- **源文件**：`packages/go/platform/response/response.go`（改）、`apps/auth-service/internal/mfachallenge/challenge.go`（新）、`apps/auth-service/internal/mfachallenge/contracttest.go`（新）、`apps/auth-service/internal/mfachallenge/challenge_test.go`（新）、`apps/auth-service/cmd/auth-service/main.go`（改，装配入口）
- **依赖**：无
- **验收**：`CodeNeedsMFA=NEEDS_MFA` 映射 401；`mfachallenge` 两个 adapter（Redis/Memory）通过同一 `RunChallengeContract`（一次性、重放、过期、跨实例、503、空参数）；生产装配用 Redis。
- **注意**：`New(cred)` / `NewRedisStore(rdb)` / `NewMemoryStore()` 三构造函数齐全；`Consume` 四态映射与 `oidc/code_store.go` 逐字对齐。

#### T02 · Login 强制 MFA 签发分支 `P0`
- **源文件**：`apps/auth-service/internal/usecase/auth_usecase.go`（改）、`apps/auth-service/internal/usecase/auth_usecase_test.go`（改）、`apps/auth-service/internal/usecase/needs_mfa_usecase_test.go`（新）
- **依赖**：T01
- **验收**：密码正确 + (`MFAEnabled` 或 `RequireMFA`) → 返回精确 `*APIError{Code:"NEEDS_MFA",Details.mfa_token非空,expires_in:300}`；**无会话/Cookie、无 token**；存储不可用→503；密码错误仍返回既有统一错误（不泄漏枚举）；未注入 challenge store 时旧测试全绿。

#### T03 · verifyMfa 协议扩展 + 会话建立 `P0`
- **源文件**：`apps/auth-service/internal/handler/router.go`（改）、`apps/auth-service/internal/handler/mfa.go`（改）、`apps/auth-service/internal/handler/session_cookie.go`（新）、`apps/auth-service/internal/handler/oidc_handler.go`（改，小）、`apps/auth-service/internal/handler/needs_mfa_handler_test.go`（新）、`apps/auth-service/cmd/auth-service/main_wiring_test.go`（新）
- **依赖**：T01
- **验收**：
  - 有 `mfa_token`：先 Consume 再 Verify；跨租户 token→401；重放→401；存储不可用→503；成功后 `iam_sso` Cookie 存在且属性正确、`{verified:true}`。
  - 无 `mfa_token`：既有 step-up 用例（`mfa_wired_test.go`、`recovery_mfa_test.go`）全绿，不新建会话。
  - `ssoLogin` 行为无回归；装配断言防止漏注入。

#### T04 · sdk-js 错误 details 与 verifyMfa 入参 `P0`
- **源文件**：`packages/sdk-js/src/envelope.ts`（改）、`packages/sdk-js/src/index.ts`（改）、`packages/sdk-js/src/envelope.test.ts`（新）、`packages/sdk-js/package.json`（改）
- **依赖**：T01
- **验收**：`IAMError` 携带 `details`；非 ok/204 语义不变；`verifyMfa(code, token)` 请求体为 `{code,mfa_token}`（无 token 时不含该字段）；`pnpm --filter @iam/sdk-js typecheck && test` 通过。

#### T05 · sdk-react adapter 归一化与端到端联调 `P0`
- **源文件**：`packages/sdk-react/src/challenge-normalizer.ts`（新）、`packages/sdk-react/src/challenge-normalizer.test.ts`（新）、`packages/sdk-react/src/sdk-operations.ts`（改）、`packages/sdk-react/src/ports.ts`（改注释）、`packages/sdk-react/src/auth-transaction.test.ts`（改，补 1 条 E2E 形状断言）
- **依赖**：T01、T04
- **验收**：`normalizeLogin` 从 `IAMError.details.mfa_token` 产出 `ChallengeOrVoid`；`verifyMfa` 把 token 作为第二参数传入；**状态机 `auth-transaction.ts` 零改动**；`pnpm --filter @iam/sdk-react test && typecheck` 全绿；六页 AST 守卫仍通过。

### 10. Shared Knowledge（跨任务约定）

1. **字段名唯一**：全链路 `mfa_token`（Go json tag、TS 属性、HTTP body 均同名）；禁止再出现 `challenge_token`/`token`/`challengeToken` 别名。
2. **TTL 单一来源**：`mfachallenge.ExpiresInSeconds = 300`；`expires_in` 是相对秒数，不是时间戳。
3. **错误码贯通**：`NEEDS_MFA`→HTTP 401→Envelope `error.code`→`IAMError.code`→adapter 识别→状态机 `mfa-required`。任何层不得把 `code` 降为字符串或吞掉 `details`。
4. **精确错误类型**：Go 侧一律返回 `*response.APIError`；`Fail` 用精确断言；503 用 `CodeStateUnavailable`；**不用 `%w` 包装 APIError**（否则降级 500）。
5. **fail-closed**：挑战存储不可用/冲突耗尽 → 503，绝不降级放行、不吞错、不把冲突伪装成「挑战不存在」。
6. **一次性语义**：只允许 `onetime.Credential.Take` 消费；handler/usecase 不得自行拼 key 或 GETDEL。
7. **会话与 Cookie**：`iam_sso`，`HttpOnly`、`SameSite=Lax`、`Secure` 仅 TLS、`MaxAge=SSOSessionTTL`；Cookie 属性只在 `writeSSOSession` 一处定义。
8. **前端状态机不变**：`auth-transaction.ts` 与六页不动；`authorizeURL()` 只在 MFA 成功后调用；页面不读 challenge.token。
9. **向后兼容**：`NewAuthUsecase`/`NewRouter` 签名不变，新依赖用 setter 注入；生产 `main.go` 必须显式注入。

### 11. Task Dependency Graph

```mermaid
graph LR
    T01[T01 协议基座 + mfachallenge 深模块] --> T02[T02 Login 签发 NEEDS_MFA]
    T01 --> T03[T03 verify 扩展 + 会话建立]
    T01 --> T04[T04 sdk-js details + verifyMfa]
    T04 --> T05[T05 sdk-react adapter + 联调]
    T03 -.端到端验收依赖.-> T05
```

> 依赖尽量呈星形（T01 为基座）；T02/T03/T04 可并行开发，T05 在 T04 完成后接线，T03 的端到端场景由 T05 的最终联调验收覆盖。

### 12. 测试策略与删除测试（Deletion Tests）

**测试分层**
- **领域契约**（`mfachallenge/contracttest.go`）：C-01 Issue→Consume roundtrip；C-02 重复消费→`ErrInvalidChallenge`；C-03 错误 token→`ErrInvalidChallenge`；C-04 跨实例共享（Redis）；C-05 过期→`ErrInvalidChallenge`；C-06 冲突耗尽→503；C-07 存储不可用→503；C-08 空 tenant/user/token 拒绝。`RunChallengeContract` 在 Memory 与 Redis（env）两个 adapter 上跑同一组。
- **usecase**：MFA 判定、`Details` 内容、无副作用（不建会话/不签 token）、503 透传、账号枚举防护不回退。
- **handler E2E**：Login→401 NEEDS_MFA→verify（无 Cookie）→200 + `iam_sso`→authorize 静默；重放→401；跨租户 token→401；无 token step-up→200；存储故障→503。
- **前端**：`envelope.test.ts`（details 透传）、`challenge-normalizer.test.ts`（新字段名、旧别名忽略、NEEDS_MFA 分支、非法输入防御）、`auth-transaction.test.ts`（既有 12 例 + 1 条形状断言）。

**删除测试（变异必须导致用例失败）**

| # | 变异 | 必须失败的用例 |
|---|---|---|
| D1 | 删掉 `Login` 的 `(MFAEnabled||RequireMFA)` 分支 | `needs_mfa_usecase_test.go` 期望 NEEDS_MFA 的用例 |
| D2 | `Consume` 把 `NotFound` 当成功返回 | 契约 C-02/C-03 + handler 重放用例 |
| D3 | `Conflict/Unavailable` 映射为 `ErrInvalidChallenge`（401） | 契约 C-06/C-07 + handler 503 用例 |
| D4 | 用 `Get` 代替 `GetDel`（非原子） | 契约 C-01/并发一次性用例 |
| D5 | `verifyMfa` 删掉 `Challenge.TenantID == headerTenant` 检查 | handler 跨租户用例 |
| D6 | mfa_token 成功路径不建会话/不下发 Cookie | handler E2E 的 Cookie 断言 |
| D7 | `IAMError` 丢掉 `details` | `envelope.test.ts` + `challenge-normalizer.test.ts` |
| D8 | adapter 仍读 `challenge_token` 别名 | `challenge-normalizer.test.ts` |
| D9 | adapter `verifyMfa` 不传 `mfa_token` | `auth-transaction.test.ts` 的 `verifyMfa|…|token` 断言 |
| D10 | 删掉 `NEEDS_MFA → 401` 映射（落 500） | `router_test` / handler 401 断言 |
| D11 | `main.go` 漏注入 challenge store 或退回 Memory | `main_wiring_test.go` 源码级断言 |
| D12 | 前端状态机在 MFA 成功前 `authorize()` | 既有 `auth-transaction.test.ts`（已有守护） |

**全量验收命令**（命令入口以 [IMPLEMENTATION-HANDOFF §7](../2026-11-30/IMPLEMENTATION-HANDOFF-2026-11-30.md) 和 [REMOTE-DEV-ENV](../../REMOTE-DEV-ENV.md) 为准；下文是 11-29 当时在开发机执行的原始清单）：10 个 Go 模块 `go build && go vet && go test -count=1`（带 `TEST_REDIS_ADDR=localhost:6379`）；`pnpm typecheck && pnpm build`；`pnpm --filter @iam/sdk-react test`、`pnpm --filter @iam/sdk-js test`；`bash scripts/e2e-m3.sh` 无回归。
