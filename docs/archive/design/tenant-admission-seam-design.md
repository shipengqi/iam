> ## 归档（已落地设计稿，勿照此实现）
>
> 归档日期：2026-12-03 · 原位置：`docs/design/tenant-admission-seam-design.md`
>
> 租户准入 seam 去可选化 round3 设计稿。已落地（2026-11-30），文中 HANDOFF §4.24 引用指向 archive/2026-11-29/HANDOFF.md。
>
> 当前形态以代码为准；架构现状见 `docs/ARCHITECTURE.md`。

---

# 租户准入 seam 去可选化（round3 候选 2）

> 基线：`f3fe37d`。范围：`apps/auth-service`。**不改前端、不改协议**。
> 目标一句话：准入从「可选 setter + 每处自决降级」变成「构造必需依赖 + 唯一 fail-closed 出口」，并删除因此失去意义的第二配置读路径。
>
> **状态：已落地（2026-11-30）**。落地差异与取舍见 `docs/HANDOFF.md §4.24`。

## 1. 结论：目标形态

| 现状 | 目标 |
|---|---|
| 6 处 `admission != nil` 分支，5 种不同的「没准入怎么办」 | 0 处。`Admit` 失败 = 原样上抛，无分支可写 |
| `usecase.ConfigReader` 是与 `TenantAdmission` 并行的第二个租户配置 port | 只留 `TenantAdmission` 一个 port；`ConfigReader` 删除 |
| `GormConfigReader` 内部再 `NewService` → 第二个 cache / 第二个 30s TTL / 第二个 Invalidate | 全进程唯一一个 `Service` 实例，缓存命中率更高 |
| pv 两处读：`grpcserver.GormStateReader.PolicyVersion`（含 `0→1` 补丁）与 `tenantadmission` | pv 唯一来源 = `Admission.PolicyVersion()`；归一化在 module 内一处 |
| 装配错误 = 运行期静默降级 | 装配错误 = 启动期 panic（沿用 `federation: session issuer is required` 的既有风格） |

**为什么删而不是保留接口**：`ConfigReader` 的 leverage 已经被 `TenantAdmission` 完全覆盖（同一份 tenant 行、同一份 policy），保留它只产生「两个 port 读同一张表但语义不同」的分叉成本。按 deletion test：删掉 `ConfigReader` 后没有一处调用点失去能力（`GetConfig` 的全部能力都由 `Admit().Config()` 给出），只是调用点必须显式面对「准入可能失败」。这正是要买的东西。

**为什么 panic 而不是返回 error**：19 处 `NewAuthUsecase` + 11 处 `oidc.NewFlow` + 3 处 `NewServer` 的调用点若全改成 `(T, error)`，会让 15 个测试文件涌入与本候选无关的错误处理噪音；而 nil 依赖是程序员写错、不是运行期可恢复条件。仓库已有先例（`internal/federation/service.go:30`）。

## 2. 目标类型与签名

```go
// internal/tenantadmission/admission.go —— 新增装配期守卫，留住唯一不变量的 locality
// MustAdmission 供各 module 构造函数使用：nil 依赖属装配错误，启动期即失败。
func MustAdmission(a TenantAdmission) TenantAdmission // a == nil -> panic("tenantadmission: admission is required")

// internal/tenantadmission/service.go
func NewService(source ConfigSource, ownRegion string, ttl time.Duration) *Service // source == nil -> panic（原为 MemoryTenantSource 兜底 = 静默放行默认配置）
func (s *Service) Admit(...) (*Admission, error)                                  // 归一化 pv：0 -> DefaultPolicyVersion(1)，唯一位置

// internal/usecase/auth_usecase.go
func NewAuthUsecase(reader UserReader, writer UserWriter, captchas captcha.Store,
	lock *lockout.Service, admission tenantadmission.TenantAdmission) *AuthUsecase // admission 必需
// 删除：type ConfigReader、SetAdmission、SetCaptchaAfter、字段 captchaAfter

// internal/oidc/flow.go
func NewFlow(codes CodeStore, refresh RefreshStore, keys *KeyManager,
	admission tenantadmission.TenantAdmission) *Flow // 删除 SetAdmission / admitForClaims 的 nil 分支

// internal/passwordreset/service.go
func NewService(...) *Service // 签名不变，admission 已在构造参数中；只删 SetAdmission + Reset 的 nil 分支

// internal/grpcserver/server.go
func NewServer(verifier TokenVerifier, sessions SessionStore, states StateReader,
	admission tenantadmission.TenantAdmission, revocations ...oidc.RevocationStore) *Server
// 删除 StateReader.PolicyVersion；pv 取 adm.PolicyVersion()；删除 "version 查询失败 -> 用 token 旧 pv" 的静默回退

// internal/handler
func (r *OIDCRouter) SetSSO(sessions sso.Store, issuer *sessionissue.Issuer) // 去掉 configs 参数
func NewOIDCRouter(...)  *OIDCRouter                                          // 新增 admission 参数，删除 SetAdmission
func NewCaptchaRouter(store captcha.Store, admission tenantadmission.TenantAdmission) *CaptchaRouter
func NewPublicRouter(admission tenantadmission.TenantAdmission, store *db.Store) *PublicRouter
```

依赖方向不变：`handler → usecase/oidc/passwordreset/grpcserver → tenantadmission → platform/db`。本轮的收益是**箭头数减少**：`handler → usecase.ConfigReader` 这条横穿用例层的边消失，只读路由与认证入口走同一条 seam。

```mermaid
classDiagram
  class TenantAdmission { <<interface>> +Admit(ctx, tenantID) (*Admission, error) +Invalidate(tenantID) }
  class Service { -source -ownRegion -ttl -cache +Admit +Invalidate }
  class GormTenantSource { +Load +LoadVersion }
  class Admission { +Config() +CustomClaims() +PolicyVersion() +Region() }
  class MustAdmission { <<func>> }
  class AuthUsecase { -admission +NewAuthUsecase(..., admission) }
  class Flow { -admission +NewFlow(..., admission) }
  class Server { -admission +NewServer(..., admission) }
  class CaptchaRouter { -admission +NewCaptchaRouter(store, admission) }
  class PublicRouter { -admission +NewPublicRouter(admission, store) }
  class OIDCRouter { -admission +SetSSO(sessions, issuer) }
  TenantAdmission <|.. Service
  Service --> GormTenantSource
  Service ..> Admission : 构造
  AuthUsecase --> TenantAdmission
  Flow --> TenantAdmission
  Server --> TenantAdmission
  CaptchaRouter --> TenantAdmission
  PublicRouter --> TenantAdmission
  OIDCRouter --> TenantAdmission
```

## 3. 调用流程（DB 故障且缓存过期时）

```mermaid
sequenceDiagram
  participant H as 入口(Login/Captcha/Public/gRPC)
  participant M as tenantadmission.Service
  participant S as GormTenantSource
  participant DB as Postgres
  H->>M: Admit(ctx, tenantID)
  M->>S: LoadVersion(缓存命中时)
  S->>DB: SELECT policy_version
  DB--xS: 故障
  M->>S: Load(完整快照)
  S->>DB: SELECT tenant
  DB--xS: 故障
  Note over M: 缓存不新鲜 -> 不降级读缓存
  M-->>H: UnavailableDenial() = 503 STATE_UNAVAILABLE
  Note over H: 无 if 分支：response.Fail(err) 原样返回<br/>（gRPC: GRPCCodeFor -> STATE_UNAVAILABLE）
```

## 4. 文件清单

| # | 路径（相对仓库根） | 动作 | 说明 |
|---|---|---|---|
| 1 | `apps/auth-service/internal/usecase/gorm_config_reader.go` | **删除** | deprecated 封装 + 第二个 `Service` 实例（第二个 cache / 第二个 Invalidate），生产 `Invalidate` 零调用 |
| 2 | `apps/auth-service/internal/tenantadmission/admission.go` | 修改 | 新增 `MustAdmission`；`PolicyVersion` 归一化语义写入 `Admit` 契约注释 |
| 3 | `apps/auth-service/internal/tenantadmission/service.go` | 修改 | `NewService` 拒绝 nil source（panic）；`Admit` 出口归一化 pv（0→1） |
| 4 | `apps/auth-service/internal/usecase/auth_usecase.go` | 修改 | 删 `ConfigReader`/`SetAdmission`/`SetCaptchaAfter`/`captchaAfter`；构造加 admission；`configFor` 去 nil 分支 |
| 5 | `apps/auth-service/internal/oidc/flow.go` | 修改 | `NewFlow` 加 admission；删 `SetAdmission` 与 `admitForClaims` 的 nil 分支（改为直接 `Admit`） |
| 6 | `apps/auth-service/internal/passwordreset/service.go` | 修改 | 删 `SetAdmission`；`Reset` 去 nil 分支（admission 已在构造参数） |
| 7 | `apps/auth-service/internal/grpcserver/server.go` | 修改 | `SetAdmission`→构造参数；`StateReader` 收窄（删 `PolicyVersion`）；pv 取 `adm.PolicyVersion()`，删除「查不到就用 token 旧 pv」的回退 |
| 8 | `apps/auth-service/internal/grpcserver/gorm_state_reader.go` | 修改 | 删 `PolicyVersion` 方法及其 `version==0 → 1` 补丁（职责移交 module） |
| 9 | `apps/auth-service/internal/handler/oidc_handler.go` | 修改 | 删 `configs` 字段/`SetAdmission`；`SetSSO` 去 configs；`ssoConfig` 去 nil 与 `r.configs` 两级回退 |
| 10 | `apps/auth-service/internal/handler/captcha_router.go` | 修改 | 构造注入 admission；`modeFor` 删 nil/`configs` 分支，`Admit` 失败原样上抛（不再退 `ModeImage`） |
| 11 | `apps/auth-service/internal/handler/public_router.go` | 修改 | 构造注入 admission；`config` 端点删 `configs` 回退与 `if err == nil` 吞错 |
| 12 | `apps/auth-service/cmd/auth-service/main.go` | 修改 | 删 `configReader`、`CAPTCHA_AFTER` 解析、5 处 `SetAdmission`；admission 前移到 usecase/flow/router 构造之前 |
| 13 | `apps/auth-service/internal/usecase/{auth_usecase,config,needs_mfa_usecase,region_integration}_test.go` | 修改 | 构造签名迁移；依赖 `captchaAfter` 的用例改为经 `StubAdmission` 注入同一字段 |
| 14 | `apps/auth-service/internal/handler/{oidc_handler,captcha_router,public_router,needs_mfa_handler,revocation_handler,mfa_wired,recovery_mfa,router}_test.go` | 修改 | 同上；`SetSSO` 去掉 configs 实参 |
| 15 | `apps/auth-service/internal/oidc/custom_claims_test.go` | 修改 | `NewFlow` 迁移 |
| 16 | `apps/auth-service/internal/grpcserver/server_test.go` | 修改 | `NewServer` 迁移；pv 断言改为断言 `Admission.PolicyVersion()`（覆盖 DB 0 值→1） |
| 17 | `apps/auth-service/internal/passwordreset/service_test.go` | 修改 | 删 `SetAdmission` 用法，改构造注入 |
| 18 | `apps/auth-service/internal/tenantadmission/service_test.go` | 修改 | 补 nil source panic 与 pv 归一化用例 |
| 19 | `docs/ARCHITECTURE.md` | 修改 | 准入章节去 `ConfigReader`/`CAPTCHA_AFTER`；写明唯一 seam 与 fail-closed 影响面 |
| 20 | `docs/HANDOFF.md` | 修改 | 记录「准入可选化已闭环」与本轮取舍 |
| 21 | `docs/tenant-admission-seam-design.md` | 新增 | 本文件 |

## 5. 任务列表（按依赖顺序，每个任务可独立验证）

### T01 — 准入必需化（认证链路）+ pv 单一来源 【P0，依赖：无】
文件：#2 #3 #4 #5 #6 #7 #8 #13 #15 #16 #17 #18
1. `MustAdmission` + `NewService` nil-source panic + pv 归一化；
2. `usecase` / `oidc.Flow` / `passwordreset` / `grpcserver` 四处构造注入、删 nil 分支；
3. `StateReader.PolicyVersion` 与 `GormStateReader.PolicyVersion` 删除，gRPC pv 改取 `Admission`；
4. 迁移上述包内测试。

**验证**：`go build ./... && go test ./internal/usecase/... ./internal/oidc/... ./internal/passwordreset/... ./internal/grpcserver/... ./internal/tenantadmission/...` 全绿；`grep -rn "admission != nil" internal/usecase internal/oidc internal/passwordreset internal/grpcserver` 无输出；`grep -rn "PolicyVersion(ctx" internal/grpcserver` 无输出。

### T02 — 只读路由必需化 + 删兼容层 + main 装配 【P0，依赖：T01】
文件：#1 #9 #10 #11 #12 #14
1. 删除 `usecase/gorm_config_reader.go`（连带 `ConfigReader` 接口已在 T01 删除）；
2. `CaptchaRouter` / `PublicRouter` / `OIDCRouter` 构造注入 admission，删 `configs` 与 nil 分支；`SetSSO` 去参；
3. `main.go` 重排：`admission` 先构造，再 `NewAuthUsecase(..., admission)`、`NewFlow(..., admission)`、`NewServer(..., admission)`、`NewCaptchaRouter(store, admission)`、`NewPublicRouter(admission, store)`；删 `CAPTCHA_AFTER`。

**验证**：`go build ./... ` 通过；`grep -rn "ConfigReader\|GormConfigReader\|SetAdmission\|CAPTCHA_AFTER" apps/` 无输出；`go test ./internal/handler/... ` 全绿；启动 `main.go`（docker-compose.dev）能过装配期。

### T03 — 守护性测试（删除测试落地）【P0，依赖：T01、T02】
文件：上述 test 文件 + 新增用例（就地加，不新建文件）
1. 每个入口补一条「准入 503/403 → 原样上抛且**未触达下游**」用例（用 `StubAdmission.SetErr` + 下游调用计数）；
2. captcha / public 各补一条「准入失败 → 503，不再返回默认策略/`ModeImage`」反例；
3. gRPC 补「`Admission.PolicyVersion()==1` 且 `fakeStates.PolicyVersion` 已不存在」；
4. `tenantadmission` 补 nil-source panic、pv 0→1、缓存新鲜降级路径保持。

**验证**：`go test ./... -count=1`；在本地临时把任一 nil 分支用 `// nolint` 方式塞回（不进版本库），对应用例必须变红。

### T04 — 文档与部署面收尾 【P1，依赖：T02、T03】
文件：#19 #20 #21
1. `ARCHITECTURE.md`：准入章节改写为「唯一 port + 构造必需 + 只读路由同样 fail-closed」；删除 `CAPTCHA_AFTER` 说明；
2. `HANDOFF.md`：记录候选 2 闭环、`ConfigReader` 已删（下游若有引用需同步）；
3. 本文件标记为已落地。

**验证**：`grep -rn "CAPTCHA_AFTER\|ConfigReader" docs/` 无残留（本设计文档的「删除」叙述除外）；文档中描述的 seam 与实际 `NewXxx` 签名逐条对齐。

```mermaid
graph LR
  T01[T01 认证链路必需化 + pv 单一来源] --> T02[T02 只读路由 + 删兼容层 + main]
  T01 --> T03[T03 守护性测试]
  T02 --> T03
  T02 --> T04[T04 文档与部署面]
  T03 --> T04
```

## 6. 删除测试清单（删掉后应当变红的测试）

| 若重新引入 | 应当变红的测试 / 检查 |
|---|---|
| 任何 `admission` 可选（setter 或 nil 容忍） | **编译失败**：`NewAuthUsecase`/`NewFlow`/`NewServer`/`NewCaptchaRouter`/`NewPublicRouter` 少参；这是最强守护，先于任何行为断言 |
| `usecase.configFor` 的 nil→默认配置分支 | `TestLoginFailsClosedOnAdmissionUnavailable`：断言 503 且 `lockout.Failures`、`UserReader.GetByPhone` 调用计数均为 0 |
| `captcha.modeFor` 的 `return ModeImage` 降级 | `TestCaptchaGenerateFailsClosedOnAdmissionUnavailable`：断言 503 且响应体无 `challenge` |
| `public.config` 的 `if err == nil { cfg = loaded }` 吞错 | `TestPublicConfigFailsClosedOnAdmissionUnavailable`：断言 503 且不含 `password.min_length` |
| `grpcserver` 的 `if s.admission != nil` 跳过准入 | `TestValidateTokenDeniedByAdmission` 已存在（RegionDenial/Unavailable + `stub.CallCount()==1`），补 `fakeStates` 全计数为 0 |
| `grpcserver` 的「pv 查不到就用 token 旧 pv」回退 | `TestValidateTokenUsesAdmittedPolicyVersion`：DB pv=0 的租户返回 1；若回退存在则返回 token 里的旧值 |
| 第二个准入实例（`NewGormConfigReader`） | `grep -c "tenantadmission.NewService(" apps/auth-service --include=*.go` 非测试代码应恰为 1 |
| `Admit` 的缓存降级被误删（反向守护） | `service_test.go` 的「DB 故障 + 缓存新鲜 → 用缓存」用例必须**仍绿**（这是唯一允许的降级位置） |

## 7. 风险与权衡

### 7.1 captcha / public 两个只读端点 fail-closed 的真实影响面

| 端点 | 改动前（DB 故障） | 改动后 | 用户可见后果 |
|---|---|---|---|
| `GET /api/v1/captcha` | 退 `ModeImage`，照常发挑战 | 503 `STATE_UNAVAILABLE` | 需要验证码的登录无法完成——**但同一时刻登录本身也已 503**（同一条 admission），所以不是新增的不可用面；`Captcha.tsx` 已有 `captcha.loadFailed` + 重试按钮 |
| `GET /api/v1/public/tenants/:t/config` | 吞错后返回**默认策略** | 503 | 登录页拿不到 `captcha_mode` / `password.min_length` / `sso_enabled`。前端 `App.tsx` 用 `Promise.allSettled` 且 `config` 可为 `null`，页面仍渲染 |

**取舍判断：接受 503，不接受默认策略。** 改动前的「可用性」是假的：它渲染出一个用默认策略的表单，用户按默认密码规则输入、提交后仍被 503 或按租户更严策略拒绝——错误信息比直接 503 更差，而且这正是 round2 要消灭的「用默认配置放行」的形状。`public/config` 的返回里没有任何需要「尽量给出值」的字段：全部是策略。

### 7.2 是否需要为只读端点保留独立配置源 —— **明确建议：不保留**

理由（按代价排序）：
1. 独立配置源 = 第二个 cache + 第二个失效入口 + 第三种 version 语义，正是本候选要消除的分叉；删除 `GormConfigReader` 后 DB 侧的 tenant 读量实际**下降**（原先认证链路与只读路由各有一份 30s cache，现在共用一份）。
2. 会重新打开「同一时刻两个端点对同一租户给出不同策略」的窗口（例如 SSO 刚被关闭，captcha 仍报 `behavior`）。
3. 若未来确有可用性诉求，正确位置是 **module 内部的降级读缓存**（`loadFresh` 在「DB 故障 + 缓存仍新鲜」时读缓存），而不是调用点回退默认值。这条路已存在且有测试守护，不需要新 port。

### 7.3 其他风险

| 风险 | 缓解 |
|---|---|
| `main.go` 构造顺序变化（admission 必须先于 usecase/flow/router） | 单点装配 + T02 的启动验证；顺序错误会编译失败或启动 panic |
| 26 处构造调用点机械改动，测试意图可能漂移 | `NewStubAdmission()` 默认「放行默认配置」，绝大多数用例语义不变；仅 `config_test.go` / `auth_usecase_test.go` 中依赖 `captchaAfter` 的 4 处需改成经 stub 注入 `Login.CaptchaAfter` |
| pv 归一化位置放错会产生第三个语义 | 只在 `Service.Admit` 出口归一化；`loadFresh` 的 version 对账仍是原始值比较（同一表示域），`GormStateReader` 的 `0→1` 补丁随之删除 |
| `StateReader.PolicyVersion` 删除影响其他调用方 | 全仓仅 `grpcserver` 使用（`grep` 已核实），无跨模块依赖 |
| **本轮不做**：`Admit(ctx, "")` 仍返回默认配置且不校验地域 | 这是 module 内部残留的 fail-open 形状，但语义是「无租户上下文」而非「准入可选」，属另一候选；且收紧会把 `passwordreset.Reset` 的错误码从 503 变为 400，需产品确认。建议下一轮单独处理 |
| **本轮不做**：OIDC 签发 token 的 `pv` 仍恒为 0（`flow.go:208`），与 gRPC 返回的真实 pv 不一致 | 改动会变更已签发 token 的可观测字段，超出本轮；已在 7.3 记录，建议单独候选 |
| **本轮不做**：`sessions`（SSO）仍是可选 setter | 与准入无关的另一个 seam，避免混入 |

## 8. 待明确事项

1. **`CAPTCHA_AFTER` 环境变量的去留**：生产装配恒注入 admission，该 env 目前**已无任何效果**（只影响 nil 分支）。T02 计划随分支一并删除。如果运维确实需要「全局兜底阈值」，正确位置是租户配置 `Login.CaptchaAfter`。→ 需确认是否接受删除该部署配置项。
2. **`public/config` 503 的前端表现**：当前前端静默留 `config=null`，用户看到默认样式的表单但提交会 503。是否需要在 `pages-web` 增加显式「服务暂不可用，请稍后重试」态？本轮 Go 侧不做，若要求同轮交付需扩范围。
