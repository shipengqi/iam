> ## 归档（已落地设计稿，勿照此实现）
>
> 归档日期：2026-12-03 · 原位置：`docs/design/security-modules-design.md`
>
> 一次性凭据 C2 与主体凭据作废 C3 的设计稿。onetime / credentialrevocation 均已落地；文中「待工程师实现」状态已过时。
>
> 当前形态以代码为准；架构现状见 `docs/ARCHITECTURE.md`。

---

# 安全深模块设计：一次性凭据（C2）与主体凭据作废（C3）

> 架构评审 round2 · 候选2 + 候选3 的具体 interface、契约测试、文件清单与任务分解
> 作者：架构师（Gao） · 语言：简体中文 · 状态：设计稿，待工程师实现
> 适用仓库：`D:/Code/projects/iam`（Go 多模块 `go.work`，10 个模块）
>
> **本轮用户约束（最高优先级）**：iam 处于开发阶段，**不做旧代码兼容**。可直接删除旧接口、deprecated 包装层与旧签名兼容，测试随接口一起改，以 deep module 为唯一真相源。C1（commit `414b002`）的 **fail-closed 核心不变量不可破坏**，但其 `AdaptLegacy` / `SetConfigReader` 兼容层本轮一并删除。

---

## 0. 事实基线（逐行核对，不凭空假设）

| 材料 | 核对到的事实 |
|---|---|
| `codebase-design/SKILL.md` + `DEEPENING.md` | deep module = 小 interface + 大行为；interface 含不变量/顺序/错误模式；**一个 adapter 是假 seam，两个才是真 seam**；删除测试验证 seam；replace-don't-layer；内部 seam 不暴露到外部 interface |
| 评审 HTML C2（98–145 行） | 七处一次性消费各自表达；MFA 恢复码 `WATCH` 3 次重试耗尽返回 `false, nil`，伪装成「码不存在」；`flow.go:15` 注释称生产可用 Redis，`main.go:84` 实际装配 Memory；`ARCHITECTURE.md:211` 承诺 Redis 存储；`HANDOFF.md:549` 承认内存待换 |
| 评审 HTML C3（147–195 行） | 撤销顺序与错误由调用方编排；`_ =` / `slog.Warn` 吞错；测试桩恒返回 nil、只断言 `called` 长度；读端 fail-closed 被写端 fail-open 抵消 |
| 评审「已评估暂不列入」（344–352 行） | `SnapshotFreshness` 假 seam、MQ 事件字段空壳等本轮不处理；「`ValidatePassword` 单调用方透传」标记为 Speculative，本轮不处理 |
| `passwordreset/store.go` | `Store.Save/Take`；Redis `Take` = `GETDEL`，`redis.Nil` → `ErrInvalidToken`，其他 err 原样返回；Memory `Take` = 删后判过期 |
| `federation/store.go` | `StateStore.Save/Take`；Memory `Take` L114-124 **先删后判**；Redis `Take` L144-160 `GETDEL` 后再判 `Expires`；两实现语义不一致 |
| `captcha/redis_store.go` | `Verify`（L25-34）与 `VerifyWithValue`（L36-42）各自 `GETDEL`；`redis.Nil` → `(false, nil)` / `("", nil)`，**「不存在」与「答案错」同码**；`Store` 接口在 `captcha.go:33-39` |
| `webauthn/redis_session.go` | `RedisSessionStore.Take` = `GETDEL` + JSON 反序列化；`SessionStore` 接口在 `store.go:42-45` |
| `mfa/redis_secret_store.go` | `ConsumeRecoveryCode` L62-113：`WATCH` 乐观锁 ×3，`errCodeNotFound`/`errNotFound` → `(false, nil)`，**`redis.TxFailedErr` 重试 3 次耗尽仍 `return false, nil`（L112）**；`SecretStore` 接口在 `totp.go:35-40` |
| `mfa/totp.go:72-98` | `Manager.Verify` 先 `store.Get` 拉全部恢复码，本地循环比对后再调 `ConsumeRecoveryCode` —— 多一次读取、存在 TOCTOU |
| `oidc/flow.go` | `CodeStore.Consume`（L19-23）、`RefreshStore.Rotate`（L26-32）；`MemoryCodeStore`（L242-273）删后判；`MemoryRefreshStore.Rotate`（L297-322）用 `used` map 做重放检测并删同用户全部 token；L18/L25 注释称「生产可用 Redis」但无 Redis 实现 |
| `cmd/auth-service/main.go` | L88 `oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), keys)` —— **生产用内存**；L71 已装配 C1 `tenantadmission.NewService`；L92-93 已有 `RedisRevocationStore`；L120 passwordreset 用 RedisStore |
| `passwordreset/service.go` | L163-164 `_ = s.revoker.RevokeUser(...)` + `_ = s.sessions.DeleteUserSessions(...)` —— 两次撤销错误被吞；L69 仍用 `tenantadmission.AdaptLegacy(configs)` 兼容层 |
| `oidc/revocation.go` | `RevocationStore` 四方法；L68/L78/L88 空配置 `return nil`（**写侧 fail-open**）；L98 `s == nil || rdb == nil` → `(false, nil)`（**读侧也 fail-open**）；`RevokeUser` 写时间点，IsRevoked 按 `iat <= marker` 判 |
| `oidc_handler.go` | L186/L189/L374 三处 `_ = ...RevokeUser` / `DeleteUserSessions` |
| `grpcserver/server.go:193-207` | `RevokeUserTokens`：撤销失败只 `slog.Error`，仍返回 `Revoked:false, nil`；`s.revocations == nil` 时返回 `Revoked:true`（**跨服务 fail-open**） |
| `admin user_service.go` | `TokenRevoker` 接口 L26-28；`publish()` L412-425：`_ = PublishUserChanged`，`RevokeUserTokens` 失败只 `slog.Warn`；触发点 suspended(221)/deleted(256)/password_changed(284)/password_reset(309) |
| `admin auth/revoker.go:24-32` | gRPC 客户端适配：`client == nil` / 空 tenant/user → `return nil`（本地 fail-open）；`ResilientClient.RevokeUserTokens`（`resilient.go:212-220`）有重试但最终 err 仍被 `publish` 吞 |
| 测试桩 | `passwordreset/service_test.go:79-91` 的 `testRevoker`/`testSessions` 恒 `return nil`，L159-160 只断言 `len(called)==1`；`admin user_service_test.go:219-226` 的 `capturingRevoker` 恒 nil，L249 只断言调用次数 —— **失败路径零覆盖** |
| `response/response.go` | `APIError{HTTPStatus,Code,Message,Details,Cause}`；本设计写作时的状态是 `Fail` 用 `err.(*APIError)` **精确类型断言**（非 `errors.As`）；**已在 `8fd5bfd` 改为 `errors.As`**（见 HANDOFF §4.25），typed-nil 守卫 + `Cause`/`Unwrap()`，包装过的精确 503 不再折成 500；`CodeStateUnavailable=503`（C1 加入） |
| `domain` | `domain.User{TenantID,ID,Status,...}`；`domain.WithTenant/TenantIDFromContext/WithSystemCall`；**无跨服务 Subject 公共类型**，`Scope` 需用原始字符串字段 |
| `go.work` / `go.mod` | auth-service 已依赖 platform、proto、go-redis、grpc；platform 已依赖 domain + go-redis + gorm；**platform 不依赖 proto/grpc**，所以 gRPC adapter 必须放 admin-apiserver；无 testify，现有测试均用标准 `testing` |
| C1 兼容层现状 | `AdaptLegacy`/`LegacyConfigReader`/`legacyAdmission` 在 `tenantadmission/stub.go:67-100`；`SetConfigReader` 在 `auth_usecase.go:69`；调用点 4 处（federation/service.go:45、oidc_handler.go:62、webauthn_router.go:35、passwordreset/service.go:69）；测试 `usecase/config_test.go` 4 处依赖它 |

---

## 1. 模块边界与依赖关系（与 C1 的关系）

```
                    ┌──────────────────────────────────────┐
                    │  C1 tenantadmission（读侧准入 gate） │
                    │  Admit(ctx, tenantID) -> *Admission  │  fail-closed 403/503
                    └───────────────┬──────────────────────┘
                                    │ 仅共享 response.CodeStateUnavailable / APIError 语义
                                    │ 不 import、不调用（零循环依赖）
                    ┌───────────────┴──────────────────────┐
                    │  C2 onetime（一次性凭据消费）        │  auth-service/internal
                    │  Issue / Take -> 四态结果             │
                    └───────────────┬──────────────────────┘
                                    │ refresh 重放时调用 C3（单向）
                    ┌───────────────┴──────────────────────┐
                    │  C3 credentialrevocation（写侧作废） │  packages/go/platform
                    │  Revoke(ctx, Scope) -> nil/503        │
                    │  Sink adapters: Redis(auth) / gRPC(admin) / Memory(test) │
                    └──────────────────────────────────────┘
```

**边界声明**：
1. **C1 是「读侧准入」**：回答「这个租户此刻能不能进来」，产出 `*Admission` 值对象；**C3 是「写侧作废」**：回答「这个主体的旧凭据必须死」，产出只有成功/不可用的二元结果。两者职责不重叠，**互不 import**，只共享 `packages/go/platform/response` 的错误码常量与「无法确认即拒绝」的语义。
2. **C2 与 C3 的唯一交点**：OIDC refresh token 重放检测成功后，调用 C3 撤销该用户（替换 `MemoryRefreshStore` 内的 `for t,e := range tokens` 家族删除）。依赖方向 C2 → C3 单向，C3 不 import C2。
3. **C1 兼容层清理（本轮一并做，不改核心）**：删除 `AdaptLegacy` / `LegacyConfigReader` / `legacyAdmission`、`AuthUsecase.SetConfigReader`；`usecase/config_test.go` 改为注入 `StubAdmission`；captcha/public 只读路由改用 `Admit(...).Config()`（用户已接受「只读路由随底层 fail-closed」的权衡）。`Service.Admit` 的地域判定、version 对账、TTL、503 fail-closed **一行不改**。这是 replace-don't-layer，不是新增兼容层。
4. **不新增框架/依赖**：沿用 go-redis、encoding/json、标准 `testing`、`response.APIError`。

---

# Part A · 系统设计

## 2. 实现思路（Design Twice）

### 2.1 候选2 一次性凭据

#### 第一次设计（最自然）—— 被否

把七处各自的 `GETDEL` / WATCH 提取成一个公共 helper：

```go
// 否决草案
func TakeOne(ctx context.Context, rdb *redis.Client, key string) (string, bool, error)
```

调用方仍持有：key 拼接、TTL、JSON 序列化、过期判定、重试次数、「重试耗尽返回什么」的全部知识。这是 **shallow wrapper**：interface 与实现几乎等大；MFA 的 `(false, nil)` 语义可以在调用方继续存在；而且它把 seam 钉死在 Redis 上，无法用内存 adapter 跑契约测试（只有一个 adapter = 假 seam）。

#### 第二次设计（深化后的最终方案）

核心洞察：**调用方不该知道「原子消费是怎么实现的」，只该拿到一个不含歧义的四态结果**。一次性语义的五个要素——原子性、过期、并发冲突、存储不可用、失败分类——全部收进 `onetime.Credential`：

```go
type Credential interface {
    Issue(ctx context.Context, key string, value any, ttl time.Duration) error
    Take(ctx context.Context, key string, out any) Result
}
```

- **小 interface**：2 个方法；`value any` 由 module 统一 JSON 编解码，领域 adapter 不再各自 marshal/unmarshal。
- **大行为**：后端原子 `GetDel`、TTL 归一化、冲突重试（有上限）、**四态结果归一化**、错误包装、key 有效性校验。
- **四态不可混淆**：`Consumed` / `NotFound` / `Conflict` / `Unavailable` 是枚举值，`Err` 仅在后两态非 nil。调用方 `switch` 后不可能把「重试耗尽」当成「码不存在」——这正是 MFA bug 的根治点。
- **两个真实 seam**：外部 seam = `Credential`，被 7 类领域 adapter 跨越；内部 seam = `Backend`，有 Redis（生产）+ Memory（测试）+ 注入式冲突 adapter（契约测试）三个实现。
- **契约测试是复用杠杆**：`onetime.RunCredentialContract(t, factory)` 一份测试，被每个领域 adapter 的 `_test.go` 调用；新增因子/渠道只加一个 factory 就自动获得并发/过期/冲突/不可用全覆盖。

| 维度 | 第一次（否决） | 第二次（采用） |
|---|---|---|
| interface | helper 函数 + 调用方 5 项知识 | 2 方法 + 四态结果 |
| 重试耗尽语义 | 调用方可继续返回 `false,nil` | 结构上只能是 `Conflict`（带错误） |
| seam 数 | 1 个且钉死 Redis（假 seam） | 外部 1 + 内部 1，均为多 adapter |
| 测试 | 每处各写各的 | 一份契约测试 × N 个 adapter |
| locality | 语义散在 7 处 | 语义只在 onetime 一处 |

### 2.2 候选3 主体凭据作废

#### 第一次设计（最自然）—— 被否

把 `_ = revoker.RevokeUser(...)` 换成聚合错误返回：

```go
// 否决草案
func revokeAll(...) error {
    errs := []error{}
    if err := revoker.RevokeUser(...); err != nil { errs = append(errs, err) }
    if err := sessions.DeleteUserSessions(...); err != nil { errs = append(errs, err) }
    return errors.Join(errs...)
}
```

**否决理由**：
- 仍是 **shallow wrapper**：调用方要决定「聚合错误要不要上抛」「顺序对不对」「跨服务 gRPC 失败算什么」，知识没进 module。
- `errors.Join` 让调用方又多一个分支；现实是调用方继续 `_ =` 或 warn-only，fail-open 不变。
- 两个服务（auth/admin）各写一份编排，仍然两套真相源；admin 的 gRPC 失败仍可被 warn 掉。
- 删除测试会证明：删掉 helper，顺序与错误策略在 N 个调用点重新出现。

#### 第二次设计（深化后的最终方案）

核心洞察：**调用方只应声明「这个主体已作废」（Scope），不应表达顺序、范围展开、失败策略或跨服务投递细节**。

把四件事收进 `credentialrevocation` deep module：

1. **范围**：`Scope{TenantID, UserID, SessionID, JTI, Reason}` 是唯一输入；module 决定展开为哪些撤销动作。
2. **顺序**：user 级撤销标记**先行**——它一落地，该用户此前签发的所有 token 立即失效（安全不变量建立）；随后才是 session 删除、sid 标记、jti 标记。
3. **失败语义（关键决策）**：
   - **关键步骤失败 → 返回 503 `*APIError`，调用方无条件上抛**，且不执行后续步骤。module 内部不吞。
   - **非关键步骤失败 → module 内部聚合**（`Reporter.Degraded` 结构化日志/指标），**不向调用方返回错误**。理由：安全不变量已由 user 标记建立，剩余失败只是清理不完整；若把它们上抛，调用方又要写分支，等于把知识还回去。
   - 采用 **fail-fast 关键步骤 + 内部聚合非关键步骤**，而非纯 `errors.Join`。这是「错误语义由实现持有」的直接体现。
4. **跨服务投递**：admin 侧 `grpc_sink` 把 gRPC 失败（含 `Revoked:false, nil` 这种伪成功）统一映射为 module 的 `Unavailable`；auth 侧 `grpcserver.RevokeUserTokens` 改为撤销失败返回 `codes.Unavailable`，不再返回伪成功。

> **顺序与写操作的协调**：撤销必须在触发它的**状态写入之前**执行（revoke-before-write）。若撤销失败，改密/停用不落库，API 返回 503；若撤销成功但随后写库失败，用户已被登出（可用性损失，fail-closed 可接受）。这是显式权衡，见 §11。

| 维度 | 第一次（否决） | 第二次（采用） |
|---|---|---|
| 调用方代码 | 手写顺序 + 错误聚合判断 | `rev.Revoke(ctx, scope)` 一行 |
| `_ =` / warn-only | 仍在 | 0 处（结构上无法吞关键错误） |
| 失败路径测试 | 桩恒 nil | `MemorySink.SetFail(step, err)` 注入真实失败 |
| 跨服务 | admin 自己判 gRPC err | `grpc_sink` 统一映射，module 统一语义 |
| 与 C1 一致性 | 无 | 同一 `response.CodeStateUnavailable` 503 fail-closed |

---

## 3. 数据结构与接口签名（Go）

### 3.1 C2 · `apps/auth-service/internal/onetime`

#### 3.1.1 外部 seam：`Credential` 与四态结果

```go
package onetime

import (
    "context"
    "time"
)

// Outcome 是一次性消费的**完整**结果分类。调用方必须 switch 覆盖全部四态；
// 本类型是「重试耗尽不得伪装成不存在」的结构性保证。
type Outcome uint8

const (
    OutcomeConsumed    Outcome = iota + 1 // 原子消费成功，out 已填充
    OutcomeNotFound                       // 不存在 / 已过期 / 已被别的实例消费（明确无错）
    OutcomeConflict                       // 并发冲突重试耗尽（Err 非 nil，绝不可当 NotFound）
    OutcomeUnavailable                    // 存储不可用（Err 非 nil，fail-closed）
)

// Result 是 Take 的唯一返回类型。
// - Outcome==Consumed/NotFound 时 Err 恒为 nil；
// - Outcome==Conflict/Unavailable 时 Err 恒非 nil，调用方必须向上抛 503。
type Result struct {
    Outcome Outcome
    Err     error
}

func (r Result) OK() bool       { return r.Outcome == OutcomeConsumed }
func (r Result) MustRetry() bool { return r.Outcome == OutcomeConflict }
func (r Result) String() string

// Credential 是一次性凭据模块的唯一外部 seam。
//
// 契约（调用方必须遵守，由契约测试守护）：
//  1. Issue 写入 value（JSON 编码）、由后端负责 TTL 过期；key 不得为空，ttl<=0 视为配置错误。
//  2. Take 原子地「取回并删除」，无论成功失败都不留可重放副本；out 为任意可 JSON 反序列化的指针。
//  3. 调用方只能 switch r.Outcome：
//       Consumed    -> 使用 out；
//       NotFound    -> 返回领域「无效/已过期」错误（不是系统错误）；
//       Conflict    -> 返回**可重试的 503**，严禁映射为「码不存在」；
//       Unavailable -> 返回 **503 fail-closed**，严禁降级放行。
//  4. 调用方不得自行拼 Redis key、不得自行解锁/重试/判过期——那些全在 module/backend 内。
type Credential interface {
    Issue(ctx context.Context, key string, value any, ttl time.Duration) error
    Take(ctx context.Context, key string, out any) Result
}

// New 构造生产实现。maxAttempts<=0 时用 DefaultMaxAttempts(3)；仅对
// Backend 返回 ErrTransientConflict 的错误重试，耗尽后返回 OutcomeConflict。
func New(b Backend, maxAttempts int) Credential

// Digest 统一 SHA-256 hex 摘要，供 MFA 恢复码等需要「明文不入 key」的 adapter 使用。
func Digest(s string) string

const DefaultMaxAttempts = 3
```

#### 3.1.2 内部 seam：`Backend`（不暴露给领域 adapter）

```go
package onetime

import (
    "context"
    "errors"
    "time"
)

// ErrTransientConflict 表示后端发生可重试的并发冲突（如 CAS 失败）。
// 只有它的实例会被 Credential 重试；重试耗尽 -> OutcomeConflict（不是 NotFound）。
var ErrTransientConflict = errors.New("onetime: transient conflict")

// Backend 是 module 内部的存储 port。领域 adapter 看不到它。
// 三个 adapter（两个真实 + 一个测试注入）：
//   - RedisBackend   （生产：GETDEL，Redis 6.2+）
//   - MemoryBackend  （测试/本地：mutex + 过期时间，Take 时无条件删除）
//   - ConflictBackend（仅契约测试：可编程返回 ErrTransientConflict / 任意错误）
//
// GetDel 返回 (value, found, err)：
//   - err != nil            -> Credential 映射为 Unavailable（除非 errors.Is(err, ErrTransientConflict)）
//   - found == false        -> Credential 映射为 NotFound
//   - found == true         -> Credential JSON 解码到 out，映射为 Consumed
type Backend interface {
    Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
    GetDel(ctx context.Context, key string) (value []byte, found bool, err error)
}

type RedisBackend struct{ /* *redis.Client */ }
func NewRedisBackend(rdb *redis.Client) *RedisBackend   // redis.Nil -> found=false,nil；其余 err 原样

type MemoryBackend struct{ /* mu, map[string]entry */ }
func NewMemoryBackend() *MemoryBackend
func (b *MemoryBackend) SetAt(key string, value []byte, expiresAt time.Time) // 契约测试制造过期

type ConflictBackend struct{ /* 可编程：n 次冲突后成功 / 恒定冲突 / 恒定错误 */ }
func NewConflictBackend(conflicts int, err error) *ConflictBackend

var _ Backend = (*RedisBackend)(nil)
var _ Backend = (*MemoryBackend)(nil)
var _ Backend = (*ConflictBackend)(nil)
```

#### 3.1.3 共享契约测试（C2 的核心交付物）

```go
package onetime

import "testing"

// RunCredentialContract 对任意 Credential 工厂跑同一组契约用例。
// 每个领域 adapter 的 _test.go 都必须调用它（factory 用该领域的构造函数 + 内存 backend）。
// opts 可声明该 adapter 是否支持跨「实例」共享（Redis 支持，Memory 不支持）。
func RunCredentialContract(t *testing.T, factory func(t *testing.T) Credential, opts ...ContractOption)

func WithCrossInstanceFactory(f func(t *testing.T) (a, b Credential)) ContractOption
```

契约测试矩阵（**全部 adapter 全部通过才算 seam 成立**）：

| # | 场景 | 注入方式 | 断言（四态） | 覆盖的原始 bug |
|---|---|---|---|---|
| C-01 | 并发消费只成功一次 | 20 goroutine 同时 `Take` 同一 key | `Consumed` 计数 **恰为 1**，其余全 `NotFound`；`Err` 全 nil | 七处原子性各自为政 |
| C-02 | 重复消费 | 成功后再次 `Take` | 第二次 `NotFound` | GETDEL / 删后判的语义一致化 |
| C-03 | 过期 | `SetAt` 把 expiresAt 设为过去（Redis 用 1ms TTL + 等待） | `NotFound`，`Err==nil` | federation 内存与 Redis 过期判定不一致 |
| C-04 | 跨实例消费（`WithCrossInstanceFactory`） | 两个 `Credential` 实例指向同一后端 | 一实例 `Consumed` → 另一实例 `NotFound` | OIDC 生产装配 Memory，跨实例保证为零 |
| C-05 | 冲突重试后成功 | `ConflictBackend(conflicts=2)` | `Consumed`，内部重试次数=3 | — |
| C-06 | **冲突耗尽** | `ConflictBackend(conflicts=99)` | **`OutcomeConflict` 且 `Err != nil`**，明确断言 `Outcome != OutcomeNotFound` | **MFA `false,nil` 伪装成「码不存在」** |
| C-07 | 存储不可用 | `ConflictBackend(err=boom)` | `OutcomeUnavailable`，`Err` 携带 boom，`errors.Is` 成立 | captcha `redis.Nil` 与真实错误混淆 |
| C-08 | 序列化 roundtrip | 结构体 / string 两类 value | `out` 与写入值深度相等 | 各处 JSON 编解码不一致 |
| C-09 | key 隔离 | tenant/ceremony 不同 key | 互不命中 | webauthn 跨租户/跨仪式复用风险 |
| C-10 | 空 key / 空 ttl | `Issue("", ...)` / `Issue(ttl=0)` | 返回错误，且后端 `Set` 未被调用 | 静默写入无过期凭据 |

#### 3.1.4 领域 adapter（7 类 / 9 个消费点）

> 领域 adapter 保留各自领域的**领域错误词汇**（如 `ErrInvalidToken`、`ErrStateInvalid`），但**只做四态到领域错误的映射**，不含任何原子性/重试/过期逻辑。

| # | 领域包与消费点（原代码） | adapter 改造 | NotFound 映射 | Conflict / Unavailable 映射 |
|---|---|---|---|---|
| 1 | `passwordreset/store.go` `Store.Take` | `RedisStore` / `MemoryStore` 改为持有 `onetime.Credential` 的薄壳；`redisKey` 保留在领域包 | `ErrInvalidToken` | `response.NewAPIError(CodeStateUnavailable, ...)` |
| 2 | `federation/store.go` `StateStore.Take`（Memory + Redis 两实现） | 两实现统一为同一 `onetime.Credential` 包装；删除各自 `Expires` 判定 | `ErrStateInvalid` | 同上 503 |
| 3 | `captcha/redis_store.go` `Verify` | `Take` 后比较答案；**区分 NotFound（无验证码）与答案错**（后者是领域校验失败，不是四态问题） | `false, nil`（无验证码）→ handler 映射 `ErrRequired`/`ErrInvalid` | `false, 503 error` |
| 4 | `captcha/redis_store.go` `VerifyWithValue` | 同上，不做答案比较 | `"", nil` | `"", 503 error` |
| 5 | `webauthn/redis_session.go` `Take` | 薄壳； ceremony key 由领域拼 | `ErrSessionInvalid` | 503 error |
| 6 | `mfa/redis_secret_store.go` `ConsumeRecoveryCode` | **存储模型改为「每个恢复码一个一次性凭据」**：key=`iam:mfa:{tenant}:{user}:rc:{gen}:{Digest(code)}`，值=空结构体，TTL=90 天；`WATCH` 与 3 重试循环**整段删除** | `false, nil`（码不存在/已用） | `false, 503 error`（**不再有 `false,nil` 的重试耗尽**） |
| 7 | `oidc/flow.go` `CodeStore.Consume` | 新建 `oidc/code_store.go`：`RedisCodeStore`（生产，onetime Redis backend）+ `MemoryCodeStore`（测试）；从 `flow.go` 删除内存实现 | `errors.New("code not found or expired")` | 503 error |
| 8 | `oidc/flow.go` `RefreshStore.Rotate` | 新建 `oidc/refresh_store.go`：token key 存「active 条目」或「used 标记」；`Take` 后若值为 used 标记 → **调用 C3 `SubjectRevocation.Revoke(ReasonRefreshReplay)` 撤销该用户**，不再自己遍历删家族 | `errors.New("refresh token not found or expired")` | 503 error |
| 9 | `mfa/totp.go` `Manager.Verify` | 删除「Get 全部恢复码再本地比对」；TOTP 失败后直接 `ConsumeRecoveryCode`，`SecretStore.Get` 签名改为 `(secret string, err error)` | `ErrInvalidCode` | 原样上抛（503） |

**各领域构造函数统一形态**（保证契约测试可注入）：

```go
// 以 passwordreset 为例；其余领域同构
func NewStore(cred onetime.Credential) *RedisStore            // 规范构造：可注入
func NewRedisStore(rdb *redis.Client) *RedisStore {            // 生产便捷构造
    return NewStore(onetime.New(onetime.NewRedisBackend(rdb)))
}
```

```go
// 领域 adapter 的错误映射模板（passwordreset）
func (s *Store) Take(ctx context.Context, tenantID, tokenHash string) (string, error) {
    var userID string
    switch r := s.cred.Take(ctx, redisKey(tenantID, tokenHash), &userID); r.Outcome {
    case onetime.OutcomeConsumed:
        return userID, nil
    case onetime.OutcomeNotFound:
        return "", ErrInvalidToken
    case onetime.OutcomeConflict, onetime.OutcomeUnavailable:
        return "", response.NewAPIError(response.CodeStateUnavailable,
            "credential store temporarily unavailable",
            map[string]any{"outcome": r.Outcome.String(), "reason": r.Err.Error()})
    default:
        return "", response.NewAPIError(response.CodeStateUnavailable, "unknown credential outcome", nil)
    }
}
```

**生产装配变更**（`cmd/auth-service/main.go`）：

```go
// 改前（L88）
flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), keys)
// 改后：授权码与 refresh token 共用同一 Redis backend 的 onetime.Credential
one := onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts)
flow := oidc.NewFlow(
    oidc.NewCodeStore(one), oidc.NewRefreshStore(one, subjectRevocation), keys,
)
```

> 至此 `ARCHITECTURE.md:211`「auth code / Session 存 Redis」从文档承诺变为生产事实；`HANDOFF.md` 中「内存实现待换」的表述删除。

### 3.2 C3 · `packages/go/platform/credentialrevocation`

> 放在 `packages/go/platform` 而非 auth-service/internal：admin-apiserver 与 auth-service 都要用同一份「作废」语义与顺序策略。**platform 不依赖 proto/grpc**——所以 gRPC 投递 adapter 放 admin-apiserver 本地，符合依赖方向。

#### 3.2.1 外部 seam：`SubjectRevocation` 与 `Scope`

```go
package credentialrevocation

import (
    "context"
    "errors"
    "time"
)

// Reason 只用于审计/日志/测试断言，**不影响撤销语义**——
// 调用方不传「怎么撤销」，只传「为什么作废」。
type Reason string

const (
    ReasonPasswordChanged Reason = "password_changed"
    ReasonPasswordReset   Reason = "password_reset"
    ReasonDisabled        Reason = "disabled"
    ReasonDeleted         Reason = "deleted"
    ReasonLogout          Reason = "logout"
    ReasonRefreshReplay   Reason = "refresh_replay"
)

// Scope 是调用方唯一需要构造的输入。
// UserID 非空时 user 级标记是关键步骤；UserID 为空时 JTI 成为关键步骤（RFC7009 单 token 撤销）。
type Scope struct {
    TenantID  string
    UserID    string
    SessionID string // 可选：精确撤销某 SSO Session
    JTI       string // 可选：精确撤销某 access token
    Reason    Reason
}

// SubjectRevocation 是唯一外部 seam。契约：
//  1. 调用方只做 `if err := rev.Revoke(ctx, scope); err != nil { return err }`：
//     禁止 `_ =`，禁止 slog.Warn 后继续，禁止自行编排顺序。
//  2. err == nil 表示安全不变量已建立（此前签发的 token 全部失效）；
//     非关键清理步骤的失败由 module 内部 Reporter 记录，不返回给调用方。
//  3. err != nil 一律是精确 *response.APIError{Code: STATE_UNAVAILABLE, 503}，
//     可被 response.Fail 直接映射；unknown 错误也映射为 503（fail-closed）。
//  4. Revoke 幂等：同一 Scope 重复调用结果相同，副作用可重复执行。
type SubjectRevocation interface {
    Revoke(ctx context.Context, scope Scope) error
}

// ErrUnavailable 是哨兵，供 errors.Is 与测试断言；对外错误仍是精确 *APIError。
var ErrUnavailable = errors.New("credential revocation unavailable")

// UnavailableError 构造精确类型错误（response.Fail 只认 *APIError，见 response.go:115）。
func UnavailableError(scope Scope, step string, cause error) error

func New(sink Sink, reporter Reporter, ttl time.Duration) SubjectRevocation

const DefaultRevocationTTL = time.Hour // 与 oidc.DefaultRevocationTTL 对齐
```

#### 3.2.2 内部 seam：`Sink`（撤销动作 port）与 `Reporter`（内部聚合口）

```go
package credentialrevocation

import "context"

// Sink 是 module 内部的撤销动作 port；调用方看不到它。
// 三个真实 adapter：
//   - RedisSink  （auth-service，写 oidc.RevocationStore + sso.Store）
//   - GRPCSink   （admin-apiserver，跨服务投递到 auth-service）
//   - MemorySink （测试，可注入每步真实失败并记录调用顺序）
type Sink interface {
    // RevokeUser：写 user 级撤销时间点 —— **关键步骤**，失败即整体 503 且不继续。
    RevokeUser(ctx context.Context, s Scope, ttl time.Duration) error
    // 以下为非关键清理步骤：失败由 Reporter 内部聚合，不向调用方返回。
    DeleteUserSessions(ctx context.Context, s Scope) error
    RevokeSession(ctx context.Context, s Scope, ttl time.Duration) error
    RevokeJTI(ctx context.Context, s Scope, ttl time.Duration) error
}

// Reporter 也是内部 seam：承载非关键步骤失败的日志/指标/告警。
// 生产 adapter 用 slog + counter；测试用 MemoryReporter 断言聚合确实发生。
type Reporter interface {
    Degraded(ctx context.Context, s Scope, step string, err error)
}

// MemorySink：可编程注入失败，供「注入真实失败做断言」使用。
type MemorySink struct{ /* mu, Calls []string, Failures map[string]error */ }
func NewMemorySink() *MemorySink
func (s *MemorySink) SetFail(step string, err error) // step ∈ {"revoke_user","delete_sessions","revoke_session","revoke_jti"}
func (s *MemorySink) Steps() []string

type MemoryReporter struct{ Events []DegradedEvent }
func (r *MemoryReporter) Degraded(ctx context.Context, s Scope, step string, err error)
```

#### 3.2.3 `Service.Revoke` 的顺序与失败语义（伪码）

```text
Revoke(ctx, scope):
  if scope.TenantID == "" or (scope.UserID == "" and scope.JTI == ""):
      return UnavailableError(scope, "validate", ErrInvalidScope)   # fail-closed

  # 关键步骤：先建立「旧凭据全失效」不变量；失败即停止，绝不继续写其它标记
  critical := "revoke_user"
  if scope.UserID == "": critical = "revoke_jti"
  if err := sink.<critical>(ctx, scope, ttl); err != nil:
      return UnavailableError(scope, critical, err)                 # 精确 *APIError 503

  # 非关键步骤：全部尝试（不过早退出），失败只内部聚合 —— 调用方零分支
  for step in [delete_sessions, revoke_session(if SessionID), revoke_jti(if JTI)]:
      if err := sink.<step>(ctx, scope, ttl); err != nil:
          reporter.Degraded(ctx, scope, step, err)                 # slog.Warn + 指标，不返回

  return nil
```

**顺序理由**：user 标记落地即满足安全不变量（读端 `IsRevoked` 按 `iat <= marker` 判定此前 token 全部无效），之后的 session/jti 清理失败不影响「旧 token 不能用」。把这四步的顺序写进 module 一处，改密/停用/删除/SCIM/登出/refresh 重放全部复用。

**失败模式映射表**：

| 事实 | module 行为 | 调用方看到 | 与 C1 一致 |
|---|---|---|---|
| 关键步骤成功，其他步骤全成功 | 返回 nil | nil | — |
| 关键步骤成功，清理步骤失败 | Reporter 内部聚合，返回 nil | nil（日志/指标可观测） | 不变量已建立，等价 C1「已准入」 |
| 关键步骤失败（Redis 不可用 / gRPC 失败 / `Revoked:false`） | 不执行后续步骤，返回 `UnavailableError` | 精确 `*APIError{503, STATE_UNAVAILABLE}` | **与 C1 的 `UnavailableDenial()` 同一码、同一类型、同一 fail-closed** |
| 未知错误 / nil sink / 非法 Scope | 同上 503 | 同上 | 默认拒绝，不降级 |

#### 3.2.4 两个真实投递 adapter

```go
// —— auth-service 本地 adapter（写本地 Redis 撤销状态）——
// apps/auth-service/internal/credentialrevocation/redis_sink.go
package credentialrevocation

type RedisSink struct {
    revocations interface{                                    // oidc.RevocationStore 的子集（duck typing，避免环）
        RevokeUser(ctx context.Context, tenantID, userID string, ttl time.Duration) error
        RevokeSession(ctx context.Context, tenantID, sessionID string, ttl time.Duration) error
        RevokeJTI(ctx context.Context, jti string, ttl time.Duration) error
    }
    sessions interface {
        DeleteUserSessions(ctx context.Context, tenantID, userID string) error
    }
}
func NewRedisSink(revocations, sessions ...) *RedisSink
// 关键修正：oidc.RedisRevocationStore 的 nil-rdb / nil-store 分支由 "return nil" 改为 return ErrRevocationUnavailable；
//           服务端不再有「未启用撤销存储仍返回成功」的伪成功分支。
var _ platformcred.Sink = (*RedisSink)(nil)

// —— admin-apiserver 本地 adapter（跨服务投递）——
// apps/admin-apiserver/internal/credentialrevocation/grpc_sink.go
package credentialrevocation

type GRPCSink struct {
    client interface {
        RevokeUserTokens(ctx context.Context, in *authpb.RevokeUserTokensRequest,
            opts ...grpc.CallOption) (*authpb.RevokeUserTokensResponse, error)
    }
}
func NewGRPCSink(client) *GRPCSink
func (s *GRPCSink) RevokeUser(ctx, scope, ttl) error {
    if s == nil || s.client == nil { return platformcred.ErrUnavailable }   // 删掉原来的 nil->nil
    resp, err := s.client.RevokeUserTokens(ctx, &authpb.RevokeUserTokensRequest{
        TenantId: scope.TenantID, UserId: scope.UserID,
    })
    if err != nil { return fmt.Errorf("grpc revoke: %w", err) }
    if resp == nil || !resp.GetRevoked() {                     // 伪成功也必须失败
        return fmt.Errorf("grpc revoke: not confirmed: %w", platformcred.ErrUnavailable)
    }
    return nil
}
// 其余三步：admin 侧为 no-op（对端 user 标记已覆盖），返回 nil。
// 这样 admin 调用方不需要知道「跨服务只做了 user 级」这个事实。
var _ platformcred.Sink = (*GRPCSink)(nil)
```

> **gRPC 服务端同步修正**（`grpcserver/server.go:193-207`）：撤销失败返回 `status.Error(codes.Unavailable, ...)`；`s.revocations == nil` 不再是 `Revoked:true`，而是启动期校验失败或直接 `codes.Unavailable`。`ResilientClient` 现有重试保留，但最终失败必须到达 `GRPCSink`。

#### 3.2.5 调用方改造（每个调用点只剩一行声明）

```go
// passwordreset.Service.Reset（改后，撤销在密码写入之前）
if err := s.revocations.Revoke(ctx, platformcred.Scope{
    TenantID: tenantID, UserID: user.ID, Reason: platformcred.ReasonPasswordReset,
}); err != nil {
    return err                                  // 503，密码不改
}
if err := s.writer.UpdatePasswordHash(ctx, tenantID, user.ID, string(hash)); err != nil {
    return err
}
// 移除 Revoker / SessionDeleter 两个字段、两个 `_ =`、SetRevoker 等 setter

// admin UserService.SetStatus / Delete / ChangePassword / ResetPassword（改后）
if err := s.revocations.Revoke(ctx, platformcred.Scope{
    TenantID: u.TenantID, UserID: u.ID, Reason: platformcred.ReasonDisabled,
}); err != nil {
    return nil, err                             // 503，状态不改
}
// 随后才是 repo 写入；publish() 只保留事件广播，撤销分支删除

// oidc_handler.go 登出 / revoke 端点：同样改为 rev.Revoke(ctx, scope)，三处 `_ =` 删除
// refresh_store.go 重放检测：rev.Revoke(ctx, Scope{..., Reason: ReasonRefreshReplay})，删除家族遍历
```

#### 3.2.6 注入失败的测试写法

```go
func TestRevokeCriticalFailureIsFailClosed(t *testing.T) {
    sink := platformcred.NewMemorySink()
    sink.SetFail("revoke_user", errors.New("redis down"))
    reporter := platformcred.NewMemoryReporter()
    svc := platformcred.New(sink, reporter, time.Hour)

    err := svc.Revoke(ctx, platformcred.Scope{TenantID: "t1", UserID: "u1", Reason: ...})
    api, ok := err.(*response.APIError)
    if !ok || api.Code != response.CodeStateUnavailable || api.HTTPStatus != 503 {
        t.Fatalf("want fail-closed 503, got %v", err)
    }
    if got := sink.Steps(); !reflect.DeepEqual(got, []string{"revoke_user"}) {
        t.Fatalf("must stop after critical step, got %v", got)
    }
}

func TestRevokeSecondaryFailureIsAggregatedInternally(t *testing.T) {
    sink := platformcred.NewMemorySink()
    sink.SetFail("delete_sessions", errors.New("sso down"))
    reporter := platformcred.NewMemoryReporter()
    svc := platformcred.New(sink, reporter, time.Hour)

    if err := svc.Revoke(ctx, scope); err != nil {
        t.Fatalf("invariant established; caller must see nil, got %v", err)
    }
    if got := sink.Steps(); !reflect.DeepEqual(got,
        []string{"revoke_user", "delete_sessions"}) { t.Fatalf(...) }
    if len(reporter.Events) != 1 || reporter.Events[0].Step != "delete_sessions" {
        t.Fatalf("degradation must be recorded inside module, got %+v", reporter.Events)
    }
}

// 端到端注入：passwordreset 关键失败 -> 密码不得改变、撤销步骤后不得写库
func TestResetRevokeFailureLeavesPasswordUntouched(t *testing.T) { ... }

// 跨服务注入：GRPCSink 收到 Revoked:false,nil -> 必须返回 error（旧代码会吞）
func TestGRPCSinkRejectsFakeSuccess(t *testing.T) { ... }
```

---

## 4. 类图（Mermaid，两模块合一）

```mermaid
classDiagram
    %% ===== C2 一次性凭据 =====
    class Credential {
        <<interface>>
        +Issue(ctx, key, value, ttl) error
        +Take(ctx, key, out) Result
    }
    class Result {
        +Outcome Outcome
        +Err error
        +OK() bool
        +MustRetry() bool
    }
    class Outcome {
        <<enumeration>>
        Consumed
        NotFound
        Conflict
        Unavailable
    }
    class OneTimeService {
        -backend Backend
        -maxAttempts int
        +New(b, maxAttempts) Credential
        +Issue(ctx, key, value, ttl) error
        +Take(ctx, key, out) Result
        -normalize(err, found, raw) Result
        -retryConflict(ctx, key) Result
    }
    class Backend {
        <<interface>>
        +Set(ctx, key, value, ttl) error
        +GetDel(ctx, key) value, found, err
    }
    class RedisBackend
    class MemoryBackend
    class ConflictBackend
    class PasswordResetStore
    class FederationStateStore
    class CaptchaStore
    class WebAuthnSessionStore
    class MFASecretStore
    class OIDCCodeStore
    class OIDCRefreshStore

    Credential <|.. OneTimeService
    Result --> Outcome
    OneTimeService --> Result : produces
    OneTimeService --> Backend : internal seam
    Backend <|.. RedisBackend
    Backend <|.. MemoryBackend
    Backend <|.. ConflictBackend
    PasswordResetStore --> Credential : crosses seam
    FederationStateStore --> Credential
    CaptchaStore --> Credential
    WebAuthnSessionStore --> Credential
    MFASecretStore --> Credential
    OIDCCodeStore --> Credential
    OIDCRefreshStore --> Credential
    OIDCRefreshStore --> SubjectRevocation : on replay

    %% ===== C3 主体凭据作废 =====
    class SubjectRevocation {
        <<interface>>
        +Revoke(ctx, scope) error
    }
    class Scope {
        +TenantID string
        +UserID string
        +SessionID string
        +JTI string
        +Reason Reason
    }
    class RevocationService {
        -sink Sink
        -reporter Reporter
        -ttl Duration
        +New(sink, reporter, ttl) SubjectRevocation
        +Revoke(ctx, scope) error
        -criticalStep(scope) string
    }
    class Sink {
        <<interface>>
        +RevokeUser(ctx, scope, ttl) error
        +DeleteUserSessions(ctx, scope) error
        +RevokeSession(ctx, scope, ttl) error
        +RevokeJTI(ctx, scope, ttl) error
    }
    class Reporter {
        <<interface>>
        +Degraded(ctx, scope, step, err)
    }
    class RedisSink
    class GRPCSink
    class MemorySink
    class MemoryReporter

    SubjectRevocation <|.. RevocationService
    RevocationService --> Scope : consumes
    RevocationService --> Sink : internal seam
    RevocationService --> Reporter : internal seam
    Sink <|.. RedisSink
    Sink <|.. GRPCSink
    Sink <|.. MemorySink
    Reporter <|.. MemoryReporter

    class PasswordResetService
    class AdminUserService
    class OIDCHandler
    class GRPCServer
    PasswordResetService --> SubjectRevocation : crosses seam
    AdminUserService --> SubjectRevocation : crosses seam
    OIDCHandler --> SubjectRevocation : crosses seam
    GRPCServer --> Sink : backs GRPCSink
```

---

## 5. 程序调用时序图（Mermaid）

```mermaid
sequenceDiagram
    autonumber
    participant U as 客户端/管理面
    participant A as 领域 adapter (passwordreset/oidc/...)
    participant O as onetime.Service
    participant B as Backend(Redis)
    participant R as credentialrevocation.Service
    participant S as Sink(Redis 或 gRPC)
    participant G as grpcserver.RevokeUserTokens

    Note over U,G: 场景1：并发兑换同一授权码（C2） —— 只成功一次
    U->>A: Exchange(code, verifier)
    par goroutine 1
        A->>O: Take(key, &req)
        O->>B: GetDel(key)
        B-->>O: (bytes, found=true, nil)
        O-->>A: Result{Consumed, nil}
    and goroutine 2
        A->>O: Take(key, &req)
        O->>B: GetDel(key)
        B-->>O: (nil, found=false, nil)
        O-->>A: Result{NotFound, nil}
    end
    A-->>U: 1 成功 / 1 "invalid or expired code"

    Note over U,G: 场景2：存储冲突耗尽（C2） —— 绝不伪装成"码不存在"
    U->>A: Verify(code)
    A->>O: Take(key, &data)
    loop 最多 3 次
        O->>B: GetDel(key)
        B-->>O: ErrTransientConflict
    end
    O-->>A: Result{Conflict, err}  %% 不是 NotFound
    A-->>U: 503 STATE_UNAVAILABLE（可重试）

    Note over U,G: 场景3：改密（C3） —— 撤销先行，失败不改密码
    U->>A: Reset(token, newPassword)
    A->>R: Revoke(Scope{TenantID,UserID,ReasonPasswordReset})
    R->>S: RevokeUser(ctx, scope, ttl)
    alt 关键步骤失败
        S-->>R: error
        R-->>A: *APIError{503, STATE_UNAVAILABLE}
        A-->>U: 503（密码未改、token 未被进一步消费）
    else 关键步骤成功
        S-->>R: nil
        R->>S: DeleteUserSessions(...)
        S-->>R: error（清理失败）
        R->>R: Reporter.Degraded(内部聚合，不返回)
        R-->>A: nil
        A->>A: UpdatePasswordHash(...)
        A-->>U: 200（旧 token 已失效）
    end

    Note over U,G: 场景4：admin 停用（C3） —— 跨服务投递失败必须硬失败
    U->>A: SetStatus(suspended)
    A->>R: Revoke(Scope{...,ReasonDisabled})
    R->>S: GRPCSink.RevokeUser
    S->>G: RevokeUserTokens(tenant,user)
    G->>G: oidc.RevocationStore.RevokeUser
    alt Redis 故障
        G-->>S: codes.Unavailable
        S-->>R: error（不再有 Revoked:false,nil 伪成功）
        R-->>A: *APIError{503}
        A-->>U: 503（用户状态未变更）
    else 成功
        G-->>S: Revoked=true
        R-->>A: nil
        A->>A: repo 写入 suspended
        A-->>U: 200
    end
```

---

## 6. 删除测试验证清单（证明 seam 是真的）

### 6.1 C2 · onetime

| 删除操作 | 失败的测试 | 证明 |
|---|---|---|
| 删除 `Result.Outcome` 四态，改回 `(value, error)` | `RunCredentialContract` 的 C-06（冲突耗尽）、C-07（不可用）在**全部 9 个 adapter** 上失败 | 四态语义确实由 module 提供，删除即在 9 处重新出现歧义 |
| 删除冲突重试循环 | C-05（冲突后成功）失败；MFA adapter 的 `TestRecoveryCodeConflictNeverReturnsFalseNil` 失败 | 重试在 module 一处，MFA 的 `false,nil` bug 不可能复活 |
| 把 `NotFound` 与 `Unavailable` 合并为同一错误 | C-07 失败（断言 `Outcome == Unavailable && Err != nil`） | 失败模式不可混淆 |
| 删除 `Backend` 的 `MemoryBackend` / `ConflictBackend` | 全部契约测试无法构造；领域 adapter 测试无法注入 | 内部 seam 有 2+ 真实 adapter，不是假 seam |
| 删除 `RedisBackend.GetDel` 的 `redis.Nil → found=false` 映射 | C-02/C-03 在 Redis factory 上失败 | 生产 adapter 真实承担语义 |
| **把 `main.go` 的 code/refresh 改回 `NewMemoryCodeStore` / `NewMemoryRefreshStore`** | `TestOIDCProductionUsesRedisCredential`（装配断言：生产实例类型/跨实例契约 C-04）失败 | 修复「生产装配 Memory」不是文档口号 |
| 删除某领域 adapter（如 `MFASecretStore`）改用直接 Redis 调用 | 该包 `_test.go` 中 `RunCredentialContract` 调用消失 → 该领域不再受 C-06/C-07 守护，CI 缺失即失败 | 契约测试是真正的复用杠杆 |
| 删除 `onetime.Digest` / 每码一 key 布局 | MFA 的 `TestRecoveryCodeSingleUse` + 并发用例失败 | 恢复码原子消费不依赖 WATCH |

### 6.2 C3 · credentialrevocation

| 删除操作 | 失败的测试 | 证明 |
|---|---|---|
| 把关键步骤失败改为 `slog.Warn` 后返回 nil | `TestRevokeCriticalFailureIsFailClosed` + passwordreset/admin 端到端注入用例失败 | 写侧 fail-open 被结构性堵死，与读端 fail-closed 一致 |
| 把非关键步骤失败上抛给调用方 | `TestRevokeSecondaryFailureIsAggregatedInternally` 失败 | 失败策略确实在 module 内，调用方零分支 |
| 交换步骤顺序（先删 session 后写 user 标记） | `TestRevokeOrder` 断言 `Steps()` 精确序列失败 | 顺序是 module 的不变量，不在各调用点 |
| 把 `GRPCSink` 的 `Revoked:false,nil` 当成功 | `TestGRPCSinkRejectsFakeSuccess` + admin 端到端失败用例失败 | 跨服务伪成功不再抵消 fail-closed |
| 把 `grpcserver.RevokeUserTokens` 改回「失败返回 Revoked:false,nil」 | `server_test.go::TestRevokeUserTokensFailureReturnsUnavailable` 失败 | 服务端不再提供伪成功 |
| 删除 `MemorySink` / `MemoryReporter` | 全部失败注入用例无法编译 | 测试 adapter 真实存在，seam 不是假的 |
| 删除 `RedisSink` | auth-service 生产装配编译失败 | 生产 adapter 真实存在 |
| 把调用方的 `if err := Revoke(...); err != nil` 改回 `_ =` | 对端注入失败用例（密码/状态未变断言）失败 | 调用方无法再吞关键错误 |

---

# Part B · 任务分解

## 7. 依赖包（沿用现有，无新增框架）

```
- github.com/redis/go-redis/v9 v9.24.0        : RedisBackend / 现有 RevocationStore
- gorm.io/gorm v1.31.2                        : 既有 DB 仓储，本轮不改
- github.com/iam-platform/iam/packages/go/domain : User / Tenant / WithTenant（Scope 用原始字符串，不新造公共 Subject 类型）
- github.com/iam-platform/iam/packages/go/platform/response : APIError / CodeStateUnavailable（C1 加入，直接复用，不新增错误码）
- github.com/iam-platform/iam/packages/go/proto + google.golang.org/grpc : 仅 admin-apiserver 的 GRPCSink
- 标准库 context / encoding/json / crypto/sha256 / errors / reflect / sync / testing / time / log/slog
- 现有测试均为标准 testing，不引入 testify
```

## 8. 文件清单（相对路径 · 新增/修改/删除）

### C2 · 一次性凭据

| # | 路径 | 动作 | 说明 |
|---|---|---|---|
| 1 | `apps/auth-service/internal/onetime/onetime.go` | 新增 | `Outcome`/`Result`/`Credential`/`New`/`Digest` |
| 2 | `apps/auth-service/internal/onetime/backend.go` | 新增 | `Backend` port、`ErrTransientConflict` |
| 3 | `apps/auth-service/internal/onetime/redis_backend.go` | 新增 | 生产 adapter（GETDEL + redis.Nil 映射） |
| 4 | `apps/auth-service/internal/onetime/memory_backend.go` | 新增 | 测试 adapter（mutex + TTL，SetAt） |
| 5 | `apps/auth-service/internal/onetime/conflict_backend.go` | 新增 | 契约测试注入 adapter（冲突/错误） |
| 6 | `apps/auth-service/internal/onetime/contracttest.go` | 新增 | `RunCredentialContract` + C-01~C-10 |
| 7 | `apps/auth-service/internal/onetime/onetime_test.go` | 新增 | module 单测 + 删除测试 |
| 8 | `apps/auth-service/internal/passwordreset/store.go` | 修改 | 薄壳化；删除 GETDEL/entry 逻辑 |
| 9 | `apps/auth-service/internal/passwordreset/store_contract_test.go` | 新增 | 调用共享契约测试 |
| 10 | `apps/auth-service/internal/federation/store.go` | 修改 | Memory/Redis 两实现薄壳化；删各自过期判定 |
| 11 | `apps/auth-service/internal/federation/store_contract_test.go` | 新增 | 共享契约测试 |
| 12 | `apps/auth-service/internal/captcha/redis_store.go` | 修改 | `Verify`/`VerifyWithValue` 走同一 `Credential`；区分「不存在」与「答案错」 |
| 13 | `apps/auth-service/internal/captcha/captcha.go` | 修改 | 新增 `NewStore(onetime.Credential)` 规范构造；Store 接口形状不变 |
| 14 | `apps/auth-service/internal/captcha/store_contract_test.go` | 新增 | 共享契约测试 |
| 15 | `apps/auth-service/internal/webauthn/redis_session.go` | 修改 | `Take` 走 `Credential`，删 GETDEL/JSON 逻辑 |
| 16 | `apps/auth-service/internal/webauthn/store.go` | 修改 | 新增 `NewSessionStore(onetime.Credential)` |
| 17 | `apps/auth-service/internal/webauthn/session_contract_test.go` | 新增 | 共享契约测试 |
| 18 | `apps/auth-service/internal/mfa/redis_secret_store.go` | 修改 | 恢复码改每码一 key；**删除 WATCH 3 重试整段** |
| 19 | `apps/auth-service/internal/mfa/totp.go` | 修改 | `SecretStore.Get` 改 `(secret, err)`；`Verify` 直接调 `ConsumeRecoveryCode` |
| 20 | `apps/auth-service/internal/mfa/totp_test.go` | 修改 | 删除旧 MemorySecretStore 桩；新增冲突/不可用注入断言 |
| 21 | `apps/auth-service/internal/mfa/store_contract_test.go` | 新增 | 共享契约测试（含 C-06 重点） |
| 22 | `apps/auth-service/internal/oidc/code_store.go` | 新增 | `CodeStore` 实现（Redis + Memory，`NewCodeStore(cred)`） |
| 23 | `apps/auth-service/internal/oidc/refresh_store.go` | 新增 | `RefreshStore` 实现（used 标记 + 重放调 C3） |
| 24 | `apps/auth-service/internal/oidc/flow.go` | 修改 | 删除 L242-334 内存实现；构造函数接 `CodeStore`/`RefreshStore`；重放路径接 C3 |
| 25 | `apps/auth-service/internal/oidc/store_contract_test.go` | 新增 | code/refresh 两个 factory 的共享契约测试 |
| 26 | `apps/auth-service/cmd/auth-service/main.go` | 修改 | `onetime.New(NewRedisBackend(rdb))` 装配 code/refresh；删 C1 兼容装配 |

### C3 · 主体凭据作废

| # | 路径 | 动作 | 说明 |
|---|---|---|---|
| 27 | `packages/go/platform/credentialrevocation/revocation.go` | 新增 | `SubjectRevocation`/`Scope`/`Reason`/`ErrUnavailable`/`UnavailableError`/`New` |
| 28 | `packages/go/platform/credentialrevocation/sink.go` | 新增 | `Sink`/`Reporter` port |
| 29 | `packages/go/platform/credentialrevocation/service.go` | 新增 | 顺序、关键/非关键失败策略、幂等 |
| 30 | `packages/go/platform/credentialrevocation/memory_sink.go` | 新增 | `MemorySink`（`SetFail`）+ `MemoryReporter` |
| 31 | `packages/go/platform/credentialrevocation/service_test.go` | 新增 | 顺序/失败注入/删除测试 |
| 32 | `apps/auth-service/internal/credentialrevocation/redis_sink.go` | 新增 | 写本地 Redis 撤销状态的 Sink adapter |
| 33 | `apps/auth-service/internal/credentialrevocation/redis_sink_test.go` | 新增 | adapter 行为 + 注入错误 |
| 34 | `apps/admin-apiserver/internal/credentialrevocation/grpc_sink.go` | 新增 | 跨服务投递 adapter；拒绝伪成功 |
| 35 | `apps/admin-apiserver/internal/credentialrevocation/grpc_sink_test.go` | 新增 | gRPC 失败/伪成功映射 |
| 36 | `apps/auth-service/internal/passwordreset/service.go` | 修改 | 删 `Revoker`/`SessionDeleter` 字段与两个 `_ =`；撤销改走 C3 且在写库前；删 `AdaptLegacy` |
| 37 | `apps/auth-service/internal/passwordreset/service_test.go` | 修改 | 删恒 nil 桩与 `len(called)` 断言；注入 `MemorySink` 失败断言密码未变 |
| 38 | `apps/auth-service/internal/oidc/revocation.go` | 修改 | nil-rdb/nil-store 由 `return nil` 改 `ErrRevocationUnavailable`（读写两侧 fail-closed） |
| 39 | `apps/auth-service/internal/oidc/revocation_test.go` | 修改 | 新增 nil/unavailable 的 fail-closed 断言 |
| 40 | `apps/auth-service/internal/grpcserver/server.go` | 修改 | `RevokeUserTokens` 失败返回 `codes.Unavailable`；删伪成功分支 |
| 41 | `apps/auth-service/internal/grpcserver/server_test.go` | 修改 | 新增失败→Unavailable 用例 |
| 42 | `apps/auth-service/internal/handler/oidc_handler.go` | 修改 | 三处 `_ =` 改 `rev.Revoke`；删除 `AdaptLegacy` 装配 |
| 43 | `apps/admin-apiserver/internal/service/user_service.go` | 修改 | 删 `TokenRevoker` 接口与 `publish` 撤销分支；四个动作在写库前 `rev.Revoke` |
| 44 | `apps/admin-apiserver/internal/service/user_service_test.go` | 修改 | 删恒 nil 桩与 call-count 断言；注入失败断言状态/密码未变 |
| 45 | `apps/admin-apiserver/internal/auth/revoker.go` | 修改 | 删 nil-client → nil 的 fail-open（与 GRPCSink 合并或保留为纯传输） |
| 46 | `apps/admin-apiserver/cmd/admin-apiserver/main.go` | 修改 | 装配 `GRPCSink` + `credentialrevocation.New`，注入 `UserService` |
| 47 | `apps/auth-service/cmd/auth-service/main.go` | 修改（同 #26） | 装配 `RedisSink` + C3 module，注入 reset/flow/handler/grpcserver |
| 48 | `apps/auth-service/internal/tenantadmission/stub.go` | 修改 | **删除** `LegacyConfigReader`/`legacyAdmission`/`AdaptLegacy`（C1 核心不动） |
| 49 | `apps/auth-service/internal/tenantadmission/service_test.go` | 修改 | 删除 `TestAdaptLegacyIsFailClosed` 等兼容层用例 |
| 50 | `apps/auth-service/internal/usecase/auth_usecase.go` | 修改 | **删除** `SetConfigReader`；配置读取统一走 `Admit` |
| 51 | `apps/auth-service/internal/usecase/config_test.go` | 修改 | 4 处 `SetConfigReader` 改为注入 `StubAdmission` |
| 52 | `apps/auth-service/internal/federation/service.go` | 修改 | 删 `AdaptLegacy` 装配，注入真实 Admission |
| 53 | `apps/auth-service/internal/handler/webauthn_router.go` | 修改 | 删 `AdaptLegacy` 装配 |
| 54 | `apps/auth-service/internal/handler/captcha_router.go` | 修改 | 只读配置走 `Admit(...).Config()`（用户已接受随底层 fail-closed） |
| 55 | `apps/auth-service/internal/handler/public_router.go` | 修改 | 同上 |
| 56 | `docs/ARCHITECTURE.md` | 修改 | §6.4 更新：code/refresh 一次性凭据生产走 Redis；§6.3 补充 C3 顺序与最终一致边界 |
| 57 | `docs/HANDOFF.md` | 修改 | 删除「内存实现待换」「warn-only 撤销」表述；记录 revoke-before-write 权衡与 90 天恢复码 TTL |
| 58 | `docs/security-modules-design.md` | 新增 | 本文档 |

> **不新增第三方依赖**；所有 `go.mod` 无需修改。

## 9. 任务列表（按依赖排序，5 个任务）

### T01 · 一次性凭据 core + Backend adapters + 契约测试框架（基础设施）
- **源文件**：#1–#7（`onetime/` 7 个文件）
- **依赖**：无
- **优先级**：P0
- **验收**：`go test ./internal/onetime/...` 全绿；C-01~C-10 在三个 backend factory 上全部通过；删除测试（§6.1 前 5 行）逐条验证；无新 go.mod 依赖

### T02 · 7 类领域 adapter 接入 + OIDC 生产 Redis 装配 + C1 兼容层清理
- **源文件**：#8–#26、#48–#55（passwordreset / federation / captcha / webauthn / mfa / oidc store、`main.go` 的 C2 装配、C1 兼容层删除与测试改写）
- **依赖**：T01
- **优先级**：P0
- **验收**：每个领域包的 `_test.go` 均调用 `RunCredentialContract` 且全绿；MFA 冲突耗尽断言 `Outcome != NotFound`；`main.go` 不再出现 `NewMemoryCodeStore`/`NewMemoryRefreshStore`；`AdaptLegacy`/`SetConfigReader` 全仓 grep 为 0；C1 地域/TTL/503 用例保持通过

### T03 · 主体凭据作废 core（platform）+ 内存 adapter + 失败注入测试
- **源文件**：#27–#31（`packages/go/platform/credentialrevocation/` 5 个文件）
- **依赖**：无（与 T01 可并行；仅依赖现有 `response`）
- **优先级**：P0
- **验收**：顺序、关键失败 503、非关键内部聚合、幂等四组单测全绿；`MemorySink.SetFail` 能注入每一步；删除测试（§6.2 前 4 行）通过

### T04 · auth-service 作废接线（RedisSink / grpcserver / 改密 / 登出 / refresh 重放）
- **源文件**：#32–#33、#36–#43、#47（main 的 C3 装配）
- **依赖**：T01（refresh store 接口）、T02（C2 装配点）、T03
- **优先级**：P0
- **验收**：passwordreset 改密的关键失败用例断言密码未变；`oidc/revocation.go` nil-rdb 返回 `ErrRevocationUnavailable`；`grpcserver.RevokeUserTokens` 失败返回 `codes.Unavailable`；三处 `_ = RevokeUser` 清零；refresh 重放调 C3 而非家族遍历

### T05 · admin-apiserver 接线 + 文档 + 全量回归
- **源文件**：#34–#35、#44–#46、#56–#58
- **依赖**：T03、T04（gRPC 契约需服务端已改）
- **优先级**：P0
- **验收**：`GRPCSink` 拒绝 `Revoked:false,nil`；admin 四个动作（停用/删除/改密/SCIM 重置）失败注入均返回 503 且状态未变；`_ =`/`slog.Warn` 吞撤销错误清零；全 10 个 Go 模块 `go build ./... && go vet ./... && go test ./...` 通过；文档删除过期表述

### 任务依赖图（Mermaid）

```mermaid
graph TD
    T01[T01 onetime core + 契约测试] --> T02[T02 七类 adapter + OIDC Redis + C1 清理]
    T03[T03 credentialrevocation core] --> T04[T04 auth 作废接线]
    T01 --> T04
    T02 --> T04
    T03 --> T05[T05 admin 接线 + 文档 + 全量回归]
    T04 --> T05
```

> T01 与 T03 可并行；T02 与 T03 可并行；仅 T04/T05 有真实集成依赖，避免长链。

## 10. 共享知识（给工程师的横切约定）

1. **错误一律精确类型**：对外错误必须是 `*response.APIError`（`response.Fail` 用 `err.(*APIError)` 精确断言，不是 `errors.As`）。C2 的 Conflict/Unavailable 与 C3 的关键失败**统一映射 `response.CodeStateUnavailable` → 503**；哨兵（`ErrTransientConflict`/`ErrUnavailable`）只供内部 `errors.Is` 和测试断言。
2. **fail-closed 是唯一默认值**：nil backend / nil sink / 未知 outcome / 无法确认状态，一律拒绝或 503，绝不返回默认配置、绝不 `return nil`。这是 C1 已落地并在本轮两个 module 复用的核心不变量。
3. **四态不可降级**：`NotFound` 是业务错误（码无效/已过期），`Conflict`/`Unavailable` 是系统错误（可重试 503）。**任何路径都不得把后两者转成前者**。
4. **调用方零知识**：领域 adapter 只做「四态 → 领域错误」映射；业务调用方（passwordreset/admin user service/handler）只做「构造 Scope + 一行 Revoke + 原样上抛」。出现 `_ =`、`slog.Warn` 后继续、手写顺序，即为违反本设计。
5. **测试 replace-don't-layer**：删除旧 shallow 单测（恒 nil 桩、call-count 断言、`TestAdaptLegacyIsFailClosed`），在 deep interface 上重写；契约测试一份跑所有 adapter；断言可观测结果（Outcome/Steps/Reporter/密码哈希是否变），不断言内部实现。
6. **MFA 存储布局变更（开发期可接受）**：恢复码从「一个 JSON 数组」改为「每码一个 key」，生成代际 `gen` 使重新绑定立即作废旧码；旧代际 key 由 90 天 TTL 自然清理。Redis 测试数据需在测试前清理相关前缀。
7. **tenant ID 来源**：一律从调用方显式传入或 `domain.TenantIDFromContext(ctx)`；`Scope` 不用新造跨服务 Subject 类型，保持 `packages/go/platform` 只依赖 `domain` + `response`。
8. **auth-service 不接 MQ**（§6.3 不重开）；C3 跨服务投递只走现有 gRPC `RevokeUserTokens` + `ResilientClient` 重试，不引入新消息通道。

## 11. Anything UNCLEAR / 需人工确认的假设

1. **revoke-before-write 的可用性代价（重要）**：撤销失败时改密/停用 API 返回 503 且不落库；撤销成功但写库失败时用户已被登出。这是「安全不变量优先于可用性」的必然结果，与 C1 的 503 fail-closed 同源。**需评审显式确认**；不可默认接受后又在实现里改回 warn-only。
2. **非关键清理失败的聚合策略**：本设计选择「内部聚合、不返回错误」（理由：调用方零分支、不变量已建立）。若评审要求运维必须看到失败，通过 `Reporter` 接 slog/指标即可，**不改为上抛**。
3. **恢复码 90 天 TTL / 代际布局**：属于开发期存储 breaking change，需确认运维可接受「重新绑定后旧码立即失效、旧 key 最多留 90 天」。
4. **C1 兼容层删除范围**：本轮删除 `AdaptLegacy`/`SetConfigReader` 并让 captcha/public 只读路由随底层 fail-closed（用户已口头接受权衡3）。若某灰度租户依赖 public 配置端点在未准入时仍返回 200，需评审；本设计按「开发期无兼容」处理。
5. **`CodeStateUnavailable` 503 的网关行为**：与 C1 共用，不再新增错误码；需确认网关不对 503 无限重试。
6. **refresh 重放撤销范围**：本设计撤销**该用户全部 token**（沿用 `MemoryRefreshStore` 原有行为），通过 C3 实现，不再维护家族 token 列表。若评审要求只撤该 session，改 `Scope` 传 `SessionID` 即可，接口不变。
7. **admin 侧只做 user 级撤销**：`GRPCSink` 的其他三步为 no-op，因为对端 user 标记已覆盖所有 token；`Sink` 接口仍保留四方法，以满足统一契约与未来扩展（非假 seam：三个 adapter 中 RedisSink 真做四步）。

---

## 12. 交付摘要（给工程师的一句话）

> C2：把七处一次性消费的原子性、过期、冲突重试与四态失败语义收进 `internal/onetime`，对外只留 `Issue`/`Take` 两条方法，9 个领域消费点共用同一份 `RunCredentialContract`（冲突耗尽必须得到 `Conflict` 而非 `NotFound`），OIDC code/refresh 生产改用 Redis backend；C3：把撤销范围、顺序、失败策略与跨服务投递收进 `packages/go/platform/credentialrevocation`，调用方只写 `Revoke(ctx, Scope)` 一行，关键失败返回与 C1 同款 503、清理失败内部聚合；两处都删除旧兼容层与恒 nil 桩，用注入失败的测试证明 fail-closed 是真的。

---

## 13. 实施后修订（2026-11-29，QA 第1轮）

> 本节记录落地时对 §4/§10 的修订；上文原稿保留作为设计依据，凡与本节冲突以本节为准。

QA 独立验证发现 refresh 撤销存在双真相源缺口，已在实施中修复：

1. **删除 family-revoked 标记**：原设计在 `refresh_store.go` 保留"用户级 family-revoked 标记作读侧快速守卫"。QA 证明该独立 key 与 C3 的 user marker 互不相通——C3 撤销只写 `userRevokedKey`，不写 family key，导致被停用用户仍能靠未轮换的旧 refresh token 续期；且 family key 的 Redis 读错误被当成"未撤销"静默放行。**修复：删除第二真相源，C3/oidc.RevocationStore 的 user marker 成为唯一真相源**。
2. **Rotate 强制读侧校验**：`NewRefreshStore(cred, revocation, revocations)` 增加读侧依赖；`refreshRecord` 增 `IssuedAt`；`Rotate` 按 `Take → 过期 → IsRevoked(fail-closed) → 重放 → 轮换` 执行。`IsRevoked` 报错或依赖缺失一律 503；用 `iat <= marker` 保证撤销前签发被拒、撤销后新签发可用。重放仍调 C3 Revoke，其 user marker 自然覆盖家族，无需本地标记。生产 `main.go` 中写侧 RedisSink 与读侧 RefreshStore 共用同一 `RedisRevocationStore` 实例。
3. **APIError 包装语义**：`response.APIError` 增加 `Cause`/`Unwrap()` 让 `errors.Is` 成立；`Flow.Refresh` 原用 `%w` 包装会被 `response.Fail` 的精确类型断言降级为 500，当时先改为在 refresh 端点命中 `*APIError` 时原样返回。**传输层根因已在 `8fd5bfd` 修复**：`Fail` 改用 `errors.As`，包装过的精确错误在全部调用点都不再降级（见 HANDOFF §4.25）。
4. **回归**：新增 6 个 refresh 撤销用例（含 QA 原始复现、iat 边界、fail-closed、重放失败）；删除测试证明移除 IsRevoked 校验或还原 %w 包装都会让对应守护 FAIL。
