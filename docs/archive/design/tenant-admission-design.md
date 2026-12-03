> ## 归档（已落地设计稿，勿照此实现）
>
> 归档日期：2026-12-03 · 原位置：`docs/design/tenant-admission-design.md`
>
> 租户准入 round2 设计稿。**已被 tenant-admission-seam-design.md 部分取代**，文中 ConfigReader 兼容层已删除。
>
> 当前形态以代码为准；架构现状见 `docs/ARCHITECTURE.md`。

---

# 租户准入深模块设计（Tenant Admission Module）

> 架构评审 round2 · 候选1「地域 gate 只覆盖配置读取，403 在调用处被吞掉」的具体 interface 与任务分解
> 作者：架构师（Gao） · 语言：简体中文 · 状态：**已落地（历史设计稿，勿照此实现）**
> 适用仓库：`D:/Code/projects/iam`（Go 多模块 `go.work`）
>
> **⚠ 后续演进**：本稿中的并行配置读取 port 与可选准入 setter 已在 round3 候选2 全部删除，
> 现状以 `docs/tenant-admission-seam-design.md` 与 `HANDOFF.md §4.24` 为准。
> 阅读本稿时请把文中出现的配置读取兼容层视为历史记录，其符号已不存在。

---

## 0. 必读材料与事实基线（设计前逐一核对）

本设计建立在逐行阅读以下真实代码/文档之上，不凭空假设：

| 材料 | 关键事实 |
|---|---|
| `codebase-design/SKILL.md` + `DEEPENING.md` | deep module = 小 interface + 大行为；interface 含不变量/错误模式/配置要求；**一个 adapter 是假 seam，两个才是真 seam**；删除测试验证 seam；replace-don't-layer；内部 seam 不暴露到外部 interface |
| 评审 HTML C1（45–96 行） | gate 的 403 由各调用方自行决定是否遵守；写入侧改 region 不递增 version；缓存无 TTL；`HANDOFF.md` 的「30s TTL 兜底」只存在于 RBAC 快照 |
| `usecase/gorm_config_reader.go` | `tenantAvailability()` 私有 gate（L45-50）返回 `CodeForbidden`；`load()` 内建 L1 cache，仅 version 对账、无 TTL；DB 故障降级到缓存/默认配置；`GetConfig()` L100-111；`CustomClaims()` L115-121；`Invalidate()` L123-128 |
| `usecase/auth_usecase.go` | `ConfigReader` 接口 L35-37；`configFor()` L72-82 用 `err == nil` 吞错 → 回退 `DefaultTenantConfig`；`Login()` L102、`Register()` L223 依赖 `configFor` |
| `passwordreset/service.go` | `Reset()` L134-140 用 `e == nil` 吞错 → 用默认密码策略继续改密并撤销 token/session |
| `oidc/flow.go` | `ClaimsProvider` 接口 L87-89；`issueTokensWithRefresh()` L186-191 用 `custom, _ =` 忽略 err → 照签 token |
| `grpcserver/server.go` | `ValidateToken()` L69-130 **完全不读配置/地域**，只查 `UserActive/RolesForUser/PolicyVersion`；已有 `CodeStateUnavailable` 等错误码常量 |
| `federation/service.go` L219-225 | `createSession()` 用 `GetConfig` 且 `err != nil` 时**返回错误**（这是已 fail-closed 的正确范例，应保留并统一到新 seam） |
| `admin-apiserver/.../tenant_service.go` | `Update()` L134-150 改 `t.Region` 但**不递增 `PolicyVersion`**；`UpdateConfig()` L198 有 `PolicyVersion++`（正确范例） |
| `response/response.go` | `APIError{HTTPStatus,Code,Message,Details}`；`CodeForbidden` → 403；`Fail()` 只认精确类型 `*APIError`（**非 errors.As**），这一约束决定错误类型设计 |
| `mq/events.go` + `auth/policy_events.go` + `snapshot_freshness.go` | `EventPolicyChanged` 与 `SnapshotFreshness.Invalidate` seam 已存在；但 `HANDOFF.md:338` 明确 auth-service **不接 MQ**（§6.3 不重开），ConfigReader.Invalidate **无消费者** |
| `docs/HANDOFF.md:332,338,350,358` | 30s TTL 属于 `rbac.NewWithTTL`；ConfigReader 只靠 version 对账；OIDC 读取失败降级；地域 gate 从配置入口阻断（声称与实现不符） |
| `docs/ARCHITECTURE.md:194-207` | §6.3 策略内存化「设计已确认但生产未接入」，生产链路仍 `gRPC ValidateToken → DB 直读`；即时性退化为 MQ 最终一致「可接受」仅针对 RBAC |

**长期约定（必须遵守，不得违背）**：
1. tenant = 独立客户/法律实体，地域亲和是数据驻留基础。
2. **RBAC 内存化尚未落地**，当前生产仍是 gRPC ValidateToken → DB 直读。本设计**不宣称内存化已实现**，也不依赖它。
3. 即时性由实时退化为最终一致**必须在设计中明确记录、标注为需人工确认的权衡，不可默认接受**。
4. auth-service 保持无状态、不接 MQ（§6.3 不重开）。

---

## 1. 实现思路（Design Twice）

### 1.1 第一次设计（最自然的方案）—— 被否

直觉做法：把私有 `tenantAvailability` 提升为公开 `RegionGate.Check(ctx, tenantID) error`，四条链路在读配置前各调一次 gate，`if err != nil { return err }`。

**否决理由（用 codebase-design 词汇）**：
- 这是 **shallow wrapper**：interface 几乎等于原 gate，调用方仍需持有「先 gate、后读配置、错误要不要降级」的全部知识。
- 调用方仍可写出 `if gateErr == nil { 继续用可能已降级的配置 }`——403 依旧可被吞。知识没有 locality。
- 两个入口（gate + config reader）意味着两个 seam，调用方要编排两步，新入口极易漏掉 gate。
- 删除测试会证明：删掉 gate，四处调用点各自散架，复杂度扩散 —— 这正是要修的病。

### 1.2 第二次设计（深化后的最终方案）

核心洞察：**调用方根本不该拿到「可能被降级的配置」，也不该知道「地域/缓存/错误降级」这些知识**。它只需要一个「已准入的租户上下文」——拿到即代表允许继续，拿不到就只有一个不可辩驳的错误。

于是把 **地域判定 + 缓存新鲜度（TTL + version 对账）+ 变更失效 + fail-closed 错误语义** 全部收进一个 deep module `TenantAdmission`。对调用方只暴露**一个方法** `Admit(ctx, tenantID)`，返回一个**值对象** `*Admission`（配置 + 地域 + 版本 + claims 已备齐）。调用方拿到它直接使用；任何错误都是不可降级的拒绝，调用方无条件向上抛，不再有 `if err == nil { 降级 }` 的分支。

**深化效果对照**：

| 维度 | 第一次（否决） | 第二次（采用） |
|---|---|---|
| interface 大小 | 2 个方法 + 调用方两步编排 | 1 个 `Admit` + 1 个 `Invalidate`（后者仅装配期用） |
| 调用方知识 | 需懂地域、懂何时降级 | 只懂「拿到 Admission 就继续，拿不到就返回错误」 |
| 可降级分支 | 仍在 4 处 | 0 处（结构上无法降级） |
| locality | 散在 4 处 | 全部收敛到 module 一处 |
| seam 数 | 2（gate + reader） | 1 个外部 seam；数据源是内部 seam |

**为什么是 deep module 而非 shallow wrapper**：调用方付出「1 个方法 + 1 个值对象」的学习成本，换回地域判定、三级缓存新鲜度保障、变更失效、统一 fail-closed 错误映射四项行为；一处修复覆盖登录/重置/OIDC/gRPC 全部入口（leverage）；地域语义、TTL 数值、错误码映射只存在于一个包（locality）。这不是转发器。

---

## 2. module 边界与包位置

**新包**：`apps/auth-service/internal/tenantadmission`

**边界理由**：
- 地域 gate、配置读取、缓存失效本来就同属 auth-service 的 `internal/usecase`，把它们整体迁移到同服务内的一个 sibling 包，改动半径最小、不跨服务、不新增模块。
- 不放 `packages/go/`：这是**认证入口的准入策略**，属于 auth-service 私有关注点；admin 侧不消费它，只通过 DB 的 `policy_version` 协作（见 §6）。放 internal 避免污染公共库。
- 依赖方向：`tenantadmission` 依赖 `db.Store`、`domain`、`response` 与 `ConfigSource` port；**不反向依赖** usecase/oidc/grpcserver/handler，避免环。

---

## 3. 数据结构与接口签名（Go）

### 3.1 外部 seam：所有认证入口共用的一条缝

```go
package tenantadmission

import (
    "context"
    "net/http"
)

// TenantAdmission 是租户准入的唯一外部 seam。
//
// 契约（调用方必须遵守，已写入 interface 文档并由测试守护）：
//  1. 调用方唯一需要做的是 Admit(ctx, tenantID)，然后：
//       err != nil -> 立即、原样向上传播该错误，禁止降级、禁止用默认配置继续；
//       err == nil -> 使用返回的 *Admission，无需再做任何地域/新鲜度判断。
//  2. 拒绝错误一律是 fail-closed：地域不符 = Forbidden(403)；
//     无法确认可信状态 = Unavailable(503)。二者都不可降级。
//  3. Admission 是值对象，一旦返回即代表「已准入」；
//     它内部不含任何 error，调用方不可能从它身上读出「可降级配置」。
//
// 这是 deep module：小 interface，背后藏着地域判定 + 缓存新鲜度 + 变更失效 +
// 统一错误语义四项行为。
type TenantAdmission interface {
    // Admit 完成一次准入决策：新鲜度保证 -> 地域判定 -> 生成已准入上下文。
    // tenantID 为空串表示无租户上下文：返回默认配置，地域不设限（与现状兼容）。
    Admit(ctx context.Context, tenantID string) (*Admission, error)

    // Invalidate 供变更失效使用（装配期/MQ 消费者调用；当前 auth 无 MQ 消费者）。
    // 注意：这是 module 的运维接口，认证入口不应调用它。
    Invalidate(tenantID string)
}
```

### 3.2 值对象 `Admission`（已准入上下文）

```go
package tenantadmission

import (
    "github.com/iam-platform/iam/packages/go/domain"
)

// Admission 是「已通过准入」的租户上下文。
// 一旦构造成功即代表：配置已加载、缓存新鲜、地域已校验通过。
// 调用方拿到后直接读取即可，不需要也不允许再做降级判断。
type Admission struct {
    cfg     domain.TenantConfig
    region  string
    version int64
}

func (a *Admission) Config() domain.TenantConfig        { return a.cfg }
func (a *Admission) CustomClaims() map[string]string    { return a.cfg.Auth.CustomClaims }
func (a *Admission) PolicyVersion() int64               { return a.version }
func (a *Admission) Region() string                     { return a.region }
```

> 设计要点：`CustomClaims()` 从同一份已准入 `cfg` 派生，**消灭 OIDC 链路的第二个读取入口**（原 `ClaimsProvider` 独立读配置、独立吞错）。

### 3.3 错误语义（fail-closed，统一映射）

```go
package tenantadmission

import (
    "errors"
    "net/http"

    "github.com/iam-platform/iam/packages/go/platform/response"
)

// 两个不可降级的拒绝原因（哨兵，供 errors.Is 判定与测试断言）。
var (
    ErrRegionMismatch   = errors.New("tenant region mismatch")
    ErrStateUnavailable = errors.New("tenant state unavailable")
)

// denialCodes：与 response 包对齐的错误码。
// - 地域不符复用 CodeForbidden(403)，保持前端/网关既有语义不变。
// - 无法确认可信状态用新增 CodeStateUnavailable(503)，
//   需在 packages/go/platform/response/response.go 增加常量与 503 映射。
const CodeStateUnavailable = "STATE_UNAVAILABLE"

// newDenial 构造精确类型 *response.APIError —— 本设计成文时的关键约束是
// response.Fail 用类型断言 err.(*APIError) 而非 errors.As。该传输层缺陷已在
// 8fd5bfd 修复（Fail 改 errors.As），因此包装过的精确错误也不会降级为 500；
// 但拒绝仍应原样上抛（不得 %w 包装后吞掉），原因通过 Code 编码，
// errors.Is 判定用 IsRegionDenied / IsUnavailable。
func newDenial(kind error, code, message string, status int) error {
    return response.NewAPIError(code, message, map[string]any{
        "reason": kind.Error(),
    })
}

func IsRegionDenied(err error) bool {
    e, ok := err.(*response.APIError)
    return ok && e.Code == response.CodeForbidden
}

func IsUnavailable(err error) bool {
    e, ok := err.(*response.APIError)
    return ok && e.Code == CodeStateUnavailable
}

// GRPCCodeFor 把准入错误映射为 ValidateTokenResponse.error_code。
// gRPC 入口只调用此函数，不再自行理解地域/状态语义。
func GRPCCodeFor(err error, constRegionMismatch, constUnavailable string) string {
    switch {
    case IsRegionDenied(err):
        return constRegionMismatch // "TENANT_REGION_MISMATCH"（在 grpcserver 新增常量）
    case IsUnavailable(err):
        return constUnavailable   // 复用已有 CodeStateUnavailable
    default:
        return constUnavailable   // fail-closed：未知错误也不放行
    }
}

// HTTPStatusFor 供需要在 handler 内手动映射的场景（正常路径由 response.Fail 完成）。
func HTTPStatusFor(err error) int {
    e, ok := err.(*response.APIError)
    if !ok {
        return http.StatusServiceUnavailable
    }
    return e.HTTPStatus
}
```

### 3.4 内部 seam：`ConfigSource`（不暴露给认证入口）

按 `DEEPENING.md` 的「内部 seam vs 外部 seam」：数据源是可替换依赖，但**不是 module 的 interface**。调用方看不到它。

```go
package tenantadmission

import (
    "context"
    "errors"

    "github.com/iam-platform/iam/packages/go/domain"
)

// ConfigSource 是 deep module 内部的数据获取 port。
// 只回答「读到了什么」：配置 / 地域 / 版本；不做地域决策、不做失效。
// 两个真实 adapter：
//   - GormTenantSource（生产，DB 直读，见 §3.5）
//   - MemoryTenantSource（测试/内存，见 §3.5）
//
// ErrNotFound 表示该租户不存在（或未指定），由 module 映射为默认配置。
var ErrNotFound = errors.New("tenant not found")

type TenantSnapshot struct {
    Config        domain.TenantConfig
    Region        string
    PolicyVersion int64
}

type ConfigSource interface {
    // Load 完整读取配置 + 地域 + 版本（GORM adapter 用首个 *tenant* 查询 + Config() 解析）。
    Load(ctx context.Context, tenantID string) (TenantSnapshot, error)
    // LoadVersion 只轻量查 policy_version（GORM 用 Pluck），供缓存命中时对账；
    // 保留此方法是为沿用原 gorm_config_reader.go 的性能优化，避免每次请求都解析 JSON。
    LoadVersion(ctx context.Context, tenantID string) (int64, error)
}
```

### 3.5 两个真实 adapter（证明 seam 是真的）

```go
// —— 生产 adapter ——
// GormTenantSource 复用 packages/go/platform/db.Store，
// 用 domain.WithSystemCall(ctx) 直读 tenants 表（沿用现 gorm_config_reader.go 的 load 逻辑），
// 返回 (cfg, region, policy_version)。无缓存、无地域判定——那些属于 module。
type GormTenantSource struct { store *db.Store }
func NewGormTenantSource(store *db.Store) *GormTenantSource
func (s *GormTenantSource) Load(ctx context.Context, tenantID string) (TenantSnapshot, error)
func (s *GormTenantSource) LoadVersion(ctx context.Context, tenantID string) (int64, error)

// —— 测试/内存 adapter ——
// MemoryTenantSource 允许测试直接注入 cfg/region/version，
// 并可注入 loadErr / versionErr 模拟 DB 故障；带 LoadCalls / VersionCalls 计数验证新鲜度行为。
type MemoryTenantSource struct {
    mu           sync.Mutex
    data         map[string]TenantSnapshot
    loadErr      error
    versionErr   error
    LoadCalls    int
    VersionCalls int
}
func NewMemoryTenantSource() *MemoryTenantSource
func (m *MemoryTenantSource) Set(tenantID string, snap TenantSnapshot)
func (m *MemoryTenantSource) SetLoadErr(err error)
func (m *MemoryTenantSource) SetVersionErr(err error)
func (m *MemoryTenantSource) Load(ctx context.Context, tenantID string) (TenantSnapshot, error)
func (m *MemoryTenantSource) LoadVersion(ctx context.Context, tenantID string) (int64, error)

var _ ConfigSource = (*GormTenantSource)(nil)
var _ ConfigSource = (*MemoryTenantSource)(nil)
var _ TenantAdmission = (*Service)(nil)
```

> **Seam 数量声明**：外部 seam 恰好 1 个（`TenantAdmission.Admit`），被 4 类调用方跨越；内部 seam 1 个（`ConfigSource`），有 2 个真实 adapter（生产 DB / 测试内存），因此内部 seam 不是假的。外部 seam 的生产 adapter 是 `Service`；测试里另有 `StubAdmission`（见 §9）作为第二实现，用于四个入口的隔离测试，进一步坐实外部 seam。

### 3.6 生产实现 `Service`（行为全在内部）

```go
package tenantadmission

const DefaultCacheTTL = 30 * time.Second // 兑现 HANDOFF.md 声称却缺失的 TTL 兜底

type cacheEntry struct {
    snap      TenantSnapshot
    loadedAt  time.Time
}

type Service struct {
    source    ConfigSource
    ownRegion string        // 本集群地域（AUTH_REGION），小写规范化
    ttl       time.Duration // 缓存新鲜度上限，默认 30s
    now       func() time.Time
    mu        sync.RWMutex
    cache     map[string]cacheEntry
}

// NewService 构造生产实现。ownRegion 来自 AUTH_REGION，空表示不设地域限制。
// ttl <= 0 时使用 DefaultCacheTTL。
func NewService(source ConfigSource, ownRegion string, ttl time.Duration) *Service

// Admit：见 §5 的新鲜度与地域判定伪码。
func (s *Service) Admit(ctx context.Context, tenantID string) (*Admission, error)
func (s *Service) Invalidate(tenantID string)
```

---

## 4. 类图（Mermaid）

```mermaid
classDiagram
    class TenantAdmission {
        <<interface>>
        +Admit(ctx, tenantID) Admission
        +Invalidate(tenantID)
    }
    class Admission {
        -cfg TenantConfig
        -region string
        -version int64
        +Config() TenantConfig
        +CustomClaims() map
        +PolicyVersion() int64
        +Region() string
    }
    class Service {
        -source ConfigSource
        -ownRegion string
        -ttl Duration
        -cache map
        +NewService(source, ownRegion, ttl) Service
        +Admit(ctx, tenantID) Admission
        +Invalidate(tenantID)
        -loadFresh(ctx, tenantID) TenantSnapshot
        -checkRegion(snap) error
    }
    class ConfigSource {
        <<interface>>
        +Load(ctx, tenantID) TenantSnapshot
        +LoadVersion(ctx, tenantID) int64
    }
    class GormTenantSource {
        -store Store
        +Load(ctx, tenantID) TenantSnapshot
        +LoadVersion(ctx, tenantID) int64
    }
    class MemoryTenantSource {
        -data map
        -loadErr error
        -versionErr error
        +LoadCalls int
        +VersionCalls int
        +Set(tenantID, snap)
        +SetLoadErr(err)
        +SetVersionErr(err)
        +Load(ctx, tenantID) TenantSnapshot
        +LoadVersion(ctx, tenantID) int64
    }
    class StubAdmission {
        +Admitted Admission
        +Err error
        +Calls int
        +Admit(ctx, tenantID) Admission
        +Invalidate(tenantID)
    }
    class TenantSnapshot {
        +Config TenantConfig
        +Region string
        +PolicyVersion int64
    }
    class AuthUsecase {
        -admission TenantAdmission
        +SetAdmission(a)
        +Login(ctx, in) LoginResult
        +Register(ctx, in) User
    }
    class PasswordResetService {
        -admission TenantAdmission
        +Reset(ctx, token, pwd) error
    }
    class OIDCFlow {
        -admission TenantAdmission
        +SetAdmission(a)
        +issueTokensWithRefresh(ctx, ...) TokenResponse
    }
    class GRPCServer {
        -admission TenantAdmission
        +SetAdmission(a)
        +ValidateToken(ctx, req) ValidateTokenResponse
    }

    TenantAdmission <|.. Service
    TenantAdmission <|.. StubAdmission
    Service --> ConfigSource : uses (internal seam)
    ConfigSource <|.. GormTenantSource
    ConfigSource <|.. MemoryTenantSource
    Service --> Admission : produces
    Service --> TenantSnapshot : reads
    AuthUsecase --> TenantAdmission : crosses external seam
    PasswordResetService --> TenantAdmission : crosses external seam
    OIDCFlow --> TenantAdmission : crosses external seam
    GRPCServer --> TenantAdmission : crosses external seam
```

---

## 5. 缓存新鲜度策略与 fail-closed 行为

### 5.1 三级新鲜度保障（缺一不可，全部在 module 内部）

| 级别 | 机制 | 具体值 | 作用 |
|---|---|---|---|
| 1 | **version 对账** | 每次 `Admit` 轻量查 `tenants.policy_version`，与缓存比对 | 主动发现管理面任何 `PolicyVersion++`（含 region、config、用户变更），命中则重载 |
| 2 | **TTL 兜底** | `DefaultCacheTTL = 30s`（env `TENANT_ADMISSION_CACHE_TTL_SECONDS` 可配） | version 查询失败/消息丢失时，缓存最多存活 30s 即强制重载；**这就是 `HANDOFF.md:338` 声称却缺失的兜底，本设计将其真正落到租户配置** |
| 3 | **变更失效（主动删 key）** | `Invalidate(tenantID)` 删该租户缓存条目 | admin 侧改 region 递增 version（§6）；MQ 消费者（若未来接入）调 `Invalidate` 立即失效 |

> region 变更失效采用 **「递增 version」为主 + 「主动删 key」为辅**：admin 写入侧递增 `policy_version`（版本对账即刻发现，下一请求生效）；同进程可立即 `Invalidate`。**不宣称 auth 已接 MQ**——当前无消费者，靠 1+2 保证最终一致。

### 5.2 `Admit` 决策伪码

```text
Admit(ctx, tenantID):
  snap, err := loadFresh(ctx, tenantID)      # 三级新鲜度都在这里
  if err != nil:
      # 不可降级：既不返回默认配置，也不继续
      return nil, newDenial(ErrStateUnavailable, CodeStateUnavailable,
                            "tenant state unavailable", 503)

  if ownRegion != "" and snap.Region != "" and !EqualFold(ownRegion, snap.Region):
      return nil, newDenial(ErrRegionMismatch, CodeForbidden,
                            "tenant region mismatch", 403)

  return &Admission{cfg: snap.Config, region: snap.Region,
                    version: snap.PolicyVersion}, nil

loadFresh(ctx, tenantID):
  if tenantID == "":
      return TenantSnapshot{Config: DefaultTenantConfig()}, nil   # 无租户上下文，兼容现状

  cached, ok := cache[tenantID]
  if ok and now()-cached.loadedAt < ttl:
      v, verr := source.LoadVersion(ctx, tenantID)   # 轻量对账（见 §5.3 注）
      if verr == nil and v == cached.snap.PolicyVersion:
          return cached.snap, nil                     # 命中：未过期且版本一致
      # 版本变化或版本查询失败 -> 走完整重载（不携带旧地域！）

  snap, err := source.Load(ctx, tenantID)            # 完整重载
  if errors.Is(err, ErrNotFound):
      return TenantSnapshot{Config: DefaultTenantConfig()}, nil
  if err != nil:
      if ok and now()-cached.loadedAt < ttl:
          return cached.snap, nil                     # 仅当缓存仍新鲜时可降级读缓存
      return TenantSnapshot{}, err                    # 否则 fail-closed（交给 Admit 转 503）
  cache[tenantID] = cacheEntry{snap: snap, loadedAt: now()}
  return snap, nil
```

**关键修正点**：
- **地域判定永远在 `loadFresh` 之后、基于同一份 snap 执行**，任何分支（含缓存命中、默认配置、DB 降级）都逃不过 gate —— 彻底封死原 `configFor` 用 `err==nil` 吞掉 gate 结果的路径。
- DB 故障且缓存已过期 → 返回错误 → 503，**不再静默回退默认配置放行**（这是 fail-closed 的核心；与现状「认证核心可降级」的取舍见 §11 风险）。
- 默认配置/无租户上下文分支的 `Region` 为空 → gate 放行，保持 region-less 租户任意集群可用（与 `region_gate_test.go`、`region_integration_test.go` 一致）。

### 5.3 关于 `LoadVersion`（version 对账的轻量查询）

`ConfigSource` 定稿为 `Load` + `LoadVersion` 双方法（见 §3.4）：`LoadVersion` 用 `Pluck("policy_version")` 只查版本，供缓存命中时轻量对账，沿用原 `load()` 的性能优化，避免每次请求都解析 JSON。

- `GormTenantSource.LoadVersion` 走 `db.Store.Raw(domain.WithSystemCall(ctx)).Model(&domain.Tenant{}).Where("id = ?", tenantID).Pluck("policy_version", &v)`，与原 `load()` 完全一致。
- `MemoryTenantSource.LoadVersion` 返回 `Set()` 时记录的 version；可注入 `versionErr` 模拟对账失败，并累加 `VersionCalls` 供 TTL 用例断言。
- 若评审坚持单方法接口，可退化为 `Service` 内每次全量 `Load`（代价是每请求解析 JSON），但本设计默认双方法。

### 5.4 错误 → HTTP / gRPC 映射表（4 入口统一）

| 拒绝原因 | module 错误（精确类型） | HTTP（response.Fail 自动） | gRPC `ValidateTokenResponse.error_code` |
|---|---|---|---|
| 地域不符 | `*APIError{Code:FORBIDDEN, 403, reason=tenant region mismatch}` | 403 FORBIDDEN | `TENANT_REGION_MISMATCH`（新增常量） |
| 状态不可用/DB 故障且缓存过期/未知错误 | `*APIError{Code:STATE_UNAVAILABLE, 503}` | 503 STATE_UNAVAILABLE | `STATE_UNAVAILABLE`（已有常量） |
| 成功 | nil | — | Valid=true |

- HTTP 入口：`response.Fail(w, err)` **无需改动**即可正确映射（因为拒绝是精确 `*APIError`）。
- gRPC 入口：`code := tenantadmission.GRPCCodeFor(err, CodeTenantRegionMismatch, CodeStateUnavailable)`，然后 `return invalid(code)`。入口**不写任何地域/状态判断**。

---

## 6. 四条链路改造（逐条：改动点 / 原行为 / 新行为 / 测试断言）

> 统一改造手法：把原来持有的 `ConfigReader` / `ClaimsProvider` 依赖替换为 `TenantAdmission`，
> 在入口处 `adm, err := X.Admit(ctx, tenantID); if err != nil { return ..., err }`，
> 之后所有配置读取改为 `adm.Config()`。调用方代码里**不再出现** `err == nil` 的降级分支。

### 链路 A · 账密登录 adapter（`usecase/auth_usecase.go`）

- **改动点**：`AuthUsecase` 新增字段 `admission TenantAdmission` + `SetAdmission()`；`configFor(ctx) (domain.TenantConfig, error)` 改为返回错误（原返回单值）；`Login()`（L121）与 `Register()`（L248）改为 `cfg, err := u.configFor(ctx); if err != nil { return nil, err }`。保留 `SetConfigReader` 作为 deprecated 兼容（内部包装为 stub，**仅用于**未迁移的旧测试，见 §9）。
- **原行为**：`configFor` 用 `err == nil` 吞掉 403 → 回退 `DefaultTenantConfig` + `captchaAfter` → 跨区租户照常登录/注册。
- **新行为**：跨区租户 `Admit` 返回 403 → `Login`/`Register` 原样返回 → Handler `response.Fail` 写 403；不发 token、不写库。
- **测试断言点**（新增 `auth_usecase_test.go` 用例）：注入 `StubAdmission{Err: Forbidden}` → `Login` 返回 `*APIError{Code:FORBIDDEN}`，且 `UserReader` 未被调用（无副作用）；另一用例 `Register` 同样被阻断；`StubAdmission{Calls}` 断言每次 login/register 各调 1 次。

### 链路 B · 找回密码 adapter（`passwordreset/service.go`）

- **改动点**：`Service` 字段 `configs usecase.ConfigReader` 改为 `admission TenantAdmission`（构造参数同步替换，或新增可选 setter 兼容旧测试）；`Reset()` L134-140 改为 `adm, err := s.admission.Admit(ctx, tenantID); if err != nil { return err }`，密码策略取 `adm.Config().Password`。
- **原行为**：`e == nil` 吞错 → 用默认密码策略继续 → 改密成功并 `RevokeUser` + `DeleteUserSessions`（跨区租户仍可改密）。
- **新行为**：跨区/状态不可用 → `Reset` 返回错误 → **不**调用 `UpdatePasswordHash`、**不**撤销 token/session。
- **测试断言点**（`service_test.go` 新增）：注入返回 Forbidden 的 stub → `Reset` 返回 403；`UserWriter`/`Revoker`/`SessionDeleter` 的 mock 计数均为 0；成功路径断言用的是 `StubAdmission.Admitted.Config().Password` 的策略（证明读的是已准入配置）。

### 链路 C · OIDC / 联邦 / Passkey（`oidc/flow.go` + `federation/service.go` + `webauthn`）

- **改动点**：
  1. `oidc.Flow` 删除 `ClaimsProvider` 依赖，改为 `admission TenantAdmission` + `SetAdmission()`；`issueTokensWithRefresh()` L186-191 改为先 `adm, err := f.admission.Admit(ctx, tenantID); if err != nil { return nil, err }`，`custom := adm.CustomClaims()`；token 签发前的这一处成为强制 gate。
  2. `federation.Service.createSession()` L219-225 原本已 `err != nil → return`（正确），仅把 `s.configs.GetConfig` 换成 `s.admission.Admit(...).Config()`，语义不变。
  3. `handler/oidc_handler.go` 的 `ssoConfig()` 与 `handler/webauthn_router.go` 的配置读取一并切换到同一 seam（这两处本就返回 err，切换后语义一致）。
- **原行为**：OIDC 用 `custom, _ = CustomClaims()` 忽略 err → 跨区租户照签 access/ID token；联邦/Passkey 各自读配置（联邦已 fail-closed，但 4 处各自为政）。
- **新行为**：OIDC 签发 token 前必过 `Admit`；跨区/不可用 → `Exchange`/`Refresh` 返回错误 → **不**签发任何 token。四条认证链路共用同一条 seam。
- **测试断言点**（`custom_claims_test.go` 改造 + 新增）：跨区 stub → `flow.Exchange` 返回错误，`VerifyToken` 无法得到新 token；成功路径断言 custom claims 来自 `Admitted`（证明 ClaimsProvider 第二入口已消除）；联邦 `createSession` 用例保持原有 fail-closed 断言不回归。

### 链路 D · gRPC ValidateToken（`grpcserver/server.go`）

- **改动点**：`Server` 新增 `admission TenantAdmission` + `SetAdmission()`（`NewServer` 可变参数签名保持不变，**不破坏** `server_test.go:74`）；`ValidateToken()` 在解析出 tenantID（L100 之后）插入：

  ```go
  if s.admission != nil {
      if _, err := s.admission.Admit(ctx, tenantID); err != nil {
          code := tenantadmission.GRPCCodeFor(err, CodeTenantRegionMismatch, CodeStateUnavailable)
          return invalid(code) // 不查 UserActive/Roles/PolicyVersion，立即 fail-closed
      }
  }
  ```

  新增常量 `CodeTenantRegionMismatch = "TENANT_REGION_MISMATCH"`（L17-27 常量块）。
  在 `cmd/auth-service/main.go:178` 把同一个 `Service` 实例注入 `grpcSrv`。
- **原行为**：`ValidateToken` 完全不看地域，跨区租户只要 token 有效即 Valid=true。
- **新行为**：跨区/状态不可用 → `Valid:false, ErrorCode:TENANT_REGION_MISMATCH/STATE_UNAVAILABLE`。因为生产仍是 DB 直读，这里是**额外的准入前置检查**，不改动原有「用户停用即时生效」的 DB 直读保证。
- **测试断言点**（`server_test.go` 新增）：注入 Forbidden stub → `Valid=false && ErrorCode==CodeTenantRegionMismatch`；注入 Unavailable stub → `ErrorCode==CodeStateUnavailable`；`SetAdmission` 未注入时行为与旧测试完全一致（向后兼容）。

---

## 7. admin 写入侧改造（保证 version 对账能发现 region 变更）

**文件**：`apps/admin-apiserver/internal/service/tenant_service.go`

```go
// Update 中（原 L134-140）：
if input.Region != nil {
    region := strings.ToLower(strings.TrimSpace(*input.Region))
    if err := validateRegion(region); err != nil {
        return nil, err
    }
    if region != t.Region {          // 新增：仅当地域真正变化时才递增
        t.Region = region
        t.PolicyVersion++            // 关键修复：地域是准入语义，变更必须递增版本
        regionChanged = true
    }
}
// ... repo.Update(...)
// 可选（不阻断主流程）：regionChanged 时经 PolicyEventPublisher 广播，
// 让已接入 SnapshotFreshness 的 admin 实例立即失效；auth 侧不消费 MQ，靠 version 对账 + TTL。
```

- **原行为**（L147-150）：改 region 只更新 `UpdatedAt`，`PolicyVersion` 不变 → auth 的 L1 缓存旧地域长期留存。
- **新行为**：region 变化即 `PolicyVersion++` → 下次 `Admit` 的 version 对账即刻重载新地域并重新判定 → 跨区租户被拒（或回流的租户恢复准入）。
- **一致性声明（不可默认接受，需评审确认）**：这是一条**最终一致**链路——生效延迟 = 一次 `Admit` 的 version 查询间隔；若查询持续失败，退化到 30s TTL 上限。这是「策略内存化最终一致」权衡在租户准入上的延伸，本设计**显式记录**该延迟，不将其当作实时保证。
- **测试断言点**（`tenant_service_test.go` 新增）：改 region → `t.PolicyVersion == old+1`；改 name/status → `PolicyVersion` 不变（防止无谓全量重载）；region 传原值 → 不递增。

---

## 8. 文件清单（相对路径 · 新增/修改）

| # | 路径 | 动作 | 说明 |
|---|---|---|---|
| 1 | `apps/auth-service/internal/tenantadmission/admission.go` | 新增 | `TenantAdmission` 接口、`Admission` 值对象、`TenantSnapshot` |
| 2 | `apps/auth-service/internal/tenantadmission/errors.go` | 新增 | 哨兵错误、`IsRegionDenied`/`IsUnavailable`、`GRPCCodeFor`、`HTTPStatusFor`、`CodeStateUnavailable` |
| 3 | `apps/auth-service/internal/tenantadmission/source.go` | 新增 | `ConfigSource` port + `ErrNotFound` |
| 4 | `apps/auth-service/internal/tenantadmission/gorm_source.go` | 新增 | 生产 adapter（迁移原 `load` 的 DB 逻辑，无缓存/无 gate） |
| 5 | `apps/auth-service/internal/tenantadmission/memory_source.go` | 新增 | 测试 adapter（可编程 cfg/region/version/loadErr，LoadCalls 计数） |
| 6 | `apps/auth-service/internal/tenantadmission/service.go` | 新增 | 生产 `Service`：`Admit`/`loadFresh`/`checkRegion`/`Invalidate`，TTL=30s |
| 7 | `apps/auth-service/internal/tenantadmission/service_test.go` | 新增 | module 级行为测试（地域组合、TTL、version 对账、fail-closed、删除测试） |
| 8 | `apps/auth-service/internal/tenantadmission/stub.go` | 新增 | `StubAdmission`（外部 seam 的第二 adapter，供四入口隔离测试） |
| 9 | `apps/auth-service/internal/usecase/auth_usecase.go` | 修改 | 链路 A：`SetAdmission`、`configFor` 返回错误、Login/Register 传播；保留 deprecated `SetConfigReader` |
| 10 | `apps/auth-service/internal/passwordreset/service.go` | 修改 | 链路 B：`Reset` 走 `Admit`，移除吞错 |
| 11 | `apps/auth-service/internal/oidc/flow.go` | 修改 | 链路 C：`Flow` 改用 `Admission`，移除 `ClaimsProvider` 吞错 |
| 12 | `apps/auth-service/internal/federation/service.go` | 修改 | 链路 C：`createSession` 切到同一 seam（原已 fail-closed） |
| 13 | `apps/auth-service/internal/grpcserver/server.go` | 修改 | 链路 D：`SetAdmission` + `ValidateToken` 前置准入 + 新错误码常量 |
| 14 | `apps/auth-service/internal/handler/oidc_handler.go` | 修改 | 链路 C：`ssoConfig` 切到同一 seam |
| 15 | `apps/auth-service/internal/handler/webauthn_router.go` | 修改 | 链路 C：Passkey 配置读取切到同一 seam |
| 16 | `apps/auth-service/cmd/auth-service/main.go` | 修改 | 装配：`NewService(NewGormTenantSource(store), AUTH_REGION, ttl)`，注入 authUC/flow/reset/grpcSrv |
| 17 | `apps/admin-apiserver/internal/service/tenant_service.go` | 修改 | 写入侧：region 变化递增 `PolicyVersion`（§7） |
| 18 | `packages/go/platform/response/response.go` | 修改 | 新增 `CodeStateUnavailable` 常量 + `errorStatus[503]` 映射 |
| 19 | `apps/auth-service/internal/usecase/gorm_config_reader.go` | 修改/废弃 | 迁移后删除 gate/cache 逻辑；保留薄封装委托 `Service` 或整体移除（见 §9 兼容策略） |
| 20 | `apps/auth-service/internal/usecase/auth_usecase_test.go` | 修改/新增 | 链路 A 断言 |
| 21 | `apps/auth-service/internal/passwordreset/service_test.go` | 修改 | 链路 B 断言 |
| 22 | `apps/auth-service/internal/oidc/custom_claims_test.go` | 修改 | 链路 C 断言 |
| 23 | `apps/auth-service/internal/grpcserver/server_test.go` | 修改 | 链路 D 断言（保留旧用例） |
| 24 | `apps/admin-apiserver/internal/service/tenant_service_test.go` | 修改 | 写入侧版本递增断言 |
| 25 | `apps/auth-service/internal/usecase/region_gate_test.go` | 修改/迁移 | 见 §9：从「直接打私有 gate」迁移到「打 module 接口」 |
| 26 | `apps/auth-service/internal/usecase/region_integration_test.go` | 保留/微调 | 见 §9 |
| 27 | `docs/HANDOFF.md` | 修改 | 更新 §4.15/4.18 描述：租户配置现已有 30s TTL 兜底 + fail-closed；撤销「读取失败降级」表述 |
| 28 | `docs/ARCHITECTURE.md` | 修改 | §6.3 补充：租户准入 deep module + region 变更最终一致延迟的明确记录 |

> 不新增第三方依赖；沿用 GORM、`db.Store`、标准库、现有 `testify`（若测试文件使用）/标准 `testing`（现有测试均用标准 `testing`）。

---

## 9. 不破坏现有测试 + 删除测试验证

### 9.1 现有测试处理（含改测试的理由）

| 测试 | 处理 | 理由 |
|---|---|---|
| `region_gate_test.go`（直接调私有 `tenantAvailability`） | **迁移**到 `tenantadmission/service_test.go`，改为打 `Service.Admit` 接口 | 私有 gate 已并入 module，`tenantAvailability` 不复存在；按 DEEPENING「replace, don't layer」，旧的单测是 shallow 模块的测试，直接删除并在深接口重写 6 个地域组合 |
| `region_integration_test.go`（`NewGormConfigReader` + DB） | **保留**，构造改为 `NewService(NewGormTenantSource(db.New(gdb)), ownRegion, ttl)` | 保留真实 DB 跨区拒绝的端到端覆盖；仅替换构造函数，断言（403/放行）不变 |
| `config_test.go`（`memConfigReader` 实现 `ConfigReader`） | **保留**，通过 deprecated `SetConfigReader` 适配 | 这些测试只验证密码策略/注册开关，不涉及地域；保留兼容可避免无谓改动。适配层把 `memConfigReader` 包成 `StubAdmission{Admitted: cfg}` |
| `custom_claims_test.go`（`staticClaimsProvider`） | **修改**（新增跨区用例 + 成功用例改用 `StubAdmission`） | `ClaimsProvider` 接口被移除是本次修复的核心（消除第二读取入口）；必须改测试以验证新行为，这是必要的、理由充分的改动 |
| `service_test.go`（passwordreset，`testConfig`） | 小改：注入 `StubAdmission` | 构造参数类型变更；断言行为保持 |
| `server_test.go`（gRPC） | **保留全部旧用例**，仅新增 | `NewServer` 可变参数签名不变，`admission==nil` 时行为与旧版完全一致 |

### 9.2 删除测试（Deletion Test）—— 证明 seam 是真的

按 SKILL.md：删掉 module，复杂度若在 N 个调用点重新出现，说明 module 在真正工作。逐条列出「删什么 → 哪个测试失败」：

| 删除操作 | 失败的测试 | 证明 |
|---|---|---|
| 删除 `Service.checkRegion()`（地域判定） | `service_test.go` 的 6 个地域组合表驱动用例 + `region_integration_test.go` 跨区拒绝 | 地域语义确实集中在一处，删除即全盘失守 |
| 删除 TTL 过期判断（`now-loadedAt < ttl`） | `service_test.go::TestTTLForcesReload`（注入 versionErr + 快进时钟 → 断言 `LoadCalls` 增加） | TTL 兜底真实存在，非文档空话 |
| 删除 `Invalidate()` 的删 key | `service_test.go::TestInvalidateDropsCache`（先成功缓存 → 令数据源持续故障 → Invalidate → 下次 Admit 应 503）。**注意**：若测试末尾清除数据源故障让 version 对账重新重载，会掩盖删 key 缺失，用例退化成不敏感 | 变更失效 seam 有效；用例必须让数据源持续故障才能真正守护删 key |
| 把 `Service.Admit` 改成「出错时返回默认配置」（重演原 bug） | `service_test.go` 的 fail-closed 用例（跨区 403 / 503 / 精确 APIError）全部失败 | 模块级 fail-closed 语义真实存在，不可降级 |
| 把任一调用方的「`err != nil` 原样上抛」改成吞错放行 | 该入口的 Stub 注入用例失败（Login/Register/Reset/Exchange/ValidateToken 对 Forbidden stub 应拒绝） | **一条外部 seam 覆盖四条链路**；调用方无法自行吞错，入口侧原样上抛由 Stub 测试守护 |
| 删除 `ConfigSource` 的 `GormTenantSource` adapter | 生产装配 `main.go` 编译失败 + `region_integration_test.go` 无法构造 | 生产 adapter 真实存在 |
| 删除 `MemoryTenantSource` / `StubAdmission` | 全部 module 单测与四入口测试无法注入依赖而失败 | 测试 adapter 真实存在 → 内部/外部 seam 都不是假 seam |

> 结论：外部 seam 有 2 个 adapter（`Service` + `StubAdmission`）且被 4 类调用方跨越；内部 seam 有 2 个 adapter（GORM + Memory）。满足「两个 adapter 才是真 seam」。

---

## 10. 依赖包（沿用现有，无新增框架）

```
- gorm.io/gorm                                   : DB 查询（GormTenantSource 复用 db.Store）
- github.com/iam-platform/iam/packages/go/domain : TenantConfig / Tenant / WithSystemCall / DefaultTenantConfig
- github.com/iam-platform/iam/packages/go/platform/db    : db.Store（Raw/Scoped）
- github.com/iam-platform/iam/packages/go/platform/response : APIError / CodeForbidden / Fail（新增 CodeStateUnavailable）
- github.com/iam-platform/iam/packages/go/platform/mq     : 仅写入侧可选广播，沿用 EventPolicyChanged（不新增消费者）
- 标准库 context / errors / net/http / sync / time
- testing（现有测试均为标准 testing；如需断言库沿用仓库已有 testify，非本设计引入）
```

---

## 11. 任务列表（按依赖排序，≤5 个任务）

### T01 · 租户准入深模块（基础设施）
- **源文件**：`tenantadmission/{admission,errors,source,gorm_source,memory_source,service,stub,service_test}.go`（8 个）+ `packages/go/platform/response/response.go`
- **依赖**：无
- **优先级**：P0
- **验收**：module 单测全绿（地域 6 组合、TTL 强制重载、version 对账、Invalidate、fail-closed 503）；`response` 新增 503 映射不破坏 `response_test.go`

### T02 · 账密登录 + 找回密码链路接入
- **源文件**：`usecase/auth_usecase.go`、`passwordreset/service.go`、`usecase/auth_usecase_test.go`、`passwordreset/service_test.go`、`usecase/gorm_config_reader.go`（废弃/薄封装）、`usecase/config_test.go`（兼容适配）
- **依赖**：T01
- **优先级**：P0
- **验收**：链路 A/B 全部断言点通过；现有 config_test 不回归

### T03 · OIDC / 联邦 / Passkey 链路接入
- **源文件**：`oidc/flow.go`、`oidc/custom_claims_test.go`、`federation/service.go`、`handler/oidc_handler.go`、`handler/webauthn_router.go`
- **依赖**：T01
- **优先级**：P0
- **验收**：链路 C 断言点通过；联邦/Passkey 原 fail-closed 语义不回归

### T04 · gRPC ValidateToken 链路 + 生产装配
- **源文件**：`grpcserver/server.go`、`grpcserver/server_test.go`、`cmd/auth-service/main.go`、`usecase/region_integration_test.go`（迁移到新构造）
- **依赖**：T01
- **优先级**：P0
- **验收**：链路 D 断言点通过；`NewServer` 旧调用不破坏；main 装配注入同一 `Service` 实例；DB 集成测试（如配置 TEST_PG_DSN）跨区拒绝通过

### T05 · 写入侧版本递增 + 文档更新 + 全量回归
- **源文件**：`admin-apiserver/internal/service/tenant_service.go`、`tenant_service_test.go`、`docs/HANDOFF.md`、`docs/ARCHITECTURE.md`
- **依赖**：T01（version 契约）、T02/T03/T04（回归）
- **优先级**：P1
- **验收**：region 变更递增版本断言通过；文档撤销「读取失败降级」旧表述、补充 TTL 兜底与最终一致延迟记录；全 10 Go 模块 build/vet/test 通过

### 任务依赖图（Mermaid）

```mermaid
graph TD
    T01[T01 租户准入深模块] --> T02[T02 登录+重置接入]
    T01 --> T03[T03 OIDC/联邦/Passkey 接入]
    T01 --> T04[T04 gRPC+装配]
    T02 --> T05[T05 写入侧+文档+回归]
    T03 --> T05
    T04 --> T05
```

> T02/T03/T04 只依赖 T01，可并行；T05 收尾回归。避免长链，符合团队「任务尽量独立」约束。

---

## 12. 程序调用时序图（Mermaid）

```mermaid
sequenceDiagram
    autonumber
    participant H as HTTP/gRPC Handler
    participant E as 认证入口(Login/Reset/Flow/ValidateToken)
    participant A as tenantadmission.Service
    participant C as 本地缓存(map)
    participant S as ConfigSource(Gorm)
    participant DB as tenants 表

    Note over H,DB: 场景1：跨区租户登录/签发/校验 —— fail-closed
    H->>E: 认证请求(tenantID=t_north, AUTH_REGION=south)
    E->>A: Admit(ctx, t_north)
    A->>C: 查缓存(未过期)
    C-->>A: cached(snap, version)
    A->>S: LoadVersion(ctx, t_north)
    S->>DB: Pluck policy_version
    DB-->>S: v
    S-->>A: v
    A->>A: v == cached.version -> 用缓存snap
    A->>A: checkRegion(snap.Region=north vs own=south) -> ErrRegionMismatch
    A-->>E: error(*APIError FORBIDDEN 403)
    E-->>H: 原样上抛 err (无降级分支)
    H-->>H: response.Fail -> 403 / gRPC: TENANT_REGION_MISMATCH

    Note over H,DB: 场景2：admin 改 region -> version 递增 -> 下一请求重载
    DB->>DB: TenantService.Update(region south->east): PolicyVersion++
    H->>E: 下一次 Admit(ctx, t)
    E->>A: Admit(ctx, t)
    A->>S: LoadVersion -> v(new)
    S-->>A: v(new) != cached.version
    A->>S: Load(ctx, t)
    S->>DB: SELECT tenants(cfg, region, version)
    DB-->>S: snap(region=east)
    S-->>A: snap
    A->>C: 更新缓存(snap, now)
    A->>A: checkRegion(east vs own=south) -> 命中规则
    A-->>E: Admission 或 Forbidden
```

---

## 13. Anything UNCLEAR / 需人工确认的假设

1. **fail-closed 与可用性的取舍（重要）**：本设计把「DB 故障且缓存过期」从现状的「降级默认配置放行」改为 **503 拒绝**。这是修复「吞错」的必然要求，但会降低极端故障下的可用性。**需评审确认**是否接受；若不接受，唯一安全替代是「显式配置放行开关 + 审计告警」，但那将重新引入可降级语义，与本候选目标冲突。
2. **即时性退化（不可默认接受）**：region 变更到 auth 侧生效是**最终一致**（version 对账间隔；对账失败退化为 30s TTL）。这是 §6.3 策略内存化权衡的延伸，**需评审显式确认**该延迟可接受；本设计不宣称实时或内存化已落地。
3. **`SetConfigReader` 兼容层**：为不破坏 `config_test.go` 保留 deprecated 适配层（把旧 `ConfigReader` 包装成 `StubAdmission`）。它只在未注入 `Admission` 时生效；**生产装配必须注入真实 `Service`**。需在装配测试中断言生产路径从未走兼容层。
4. **`webauthn`/`captcha`/`public` 配置读取**：本轮把 `oidc_handler`、`webauthn_router` 切到同一 seam；`captcha_router`/`public_router` 仍读旧 `ConfigReader`（它们不涉及认证准入决策：public 配置端点本就面向未准入访客，captcha 模式是 UX 配置）。如评审要求「所有配置读取统一」，可后续迁移，但需评估 public 端点被地域 gate 阻断是否合规。
5. **HTTP 状态码 503 新增**：`response` 包原本无 503 映射；本设计新增 `CodeStateUnavailable`。需确认网关/前端对 503 的处理（不应触发无限重试）。
6. **`LoadVersion` 接口形态**：推荐 `ConfigSource` 用 `Load` + `LoadVersion` 双方法（保留原性能优化）；若评审坚持单方法接口，则 `Admit` 每次全量 `Load`（有性能代价）。本设计默认采用双方法，并在 §5.3 写明替代方案。

---

## 14. 交付摘要（给工程师的一句话）

> 把地域 gate、配置读取、缓存三级新鲜度、变更失效和 fail-closed 错误映射，整体搬进一个新包 `internal/tenantadmission` 的单个 deep module；对外只留 `Admit(ctx, tenantID) (*Admission, error)` 一条 seam，四个认证入口（登录/重置/OIDC+gRPC）一律「拿到 Admission 才继续、拿不到就原样抛错」，调用方代码里从此没有 `err == nil` 降级分支；admin 改 region 递增 `PolicyVersion` 让对账即刻发现，30s TTL 真正兜底；用 GORM 与内存两个 adapter 坐实 seam，用删除测试证明不可降级。
