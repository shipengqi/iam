# 01：启动、租户准入与错误语义

范围：P0-01、P1-03、P1-08、N11。证据 E1/E2/V。状态：P0-01 已完成 A1 验收（[证据](evidence/A1-verification-7e7b41c.md)）；P1-03、P1-08、N11 已完成 A2 边界内验收（[证据](evidence/A2-verification-6f0defd.md)）。B1～G 未因此完成。

## 1. 应当成立的链路

数据库迁移和种子 → 构造必需依赖 → 载入密钥 → 按租户预热策略 → RPC/HTTP 就绪 → 请求租户准入 → 用户和权限查询。定时对账、MQ 重载与正常请求要遵守相同的租户约束。

已有设计中密钥从 DB 恢复、策略预热、用户状态直读、Redis 临时凭据等方向可以保留。断点主要在生产调用没有满足模块 interface，以及错误被错误分类。

## 2. 双份租户参数造成生产预热/冷加载失败

证据：internal/policysnapshot/snapshot.go:90、source.go:38；cmd/auth-service/main.go:237；internal/grpcserver/server.go:413，均位于 apps/auth-service。

Snapshot.WarmUp 接受 context 和 tenantID；GormSource 要求 context 中先有同一个 tenantID。启动 context、RPC context、定时和消息回调 context 都不天然满足它。历史原程序有种子启动退出；真库冷加载断言返回 STATE_UNAVAILABLE。

2026-11-30 ECS 复现：全部 14 份 PostgreSQL up 迁移及开发种子完成后，原始 auth-service 启动退出码 1，日志为 `policy snapshot warmup failed`、`warm up tenant t-bootstrap: db: tenant context missing`。未修改业务源码或使用 overlay。远端日志为 `/opt/iam-dev/logs/auth-startup.log`，环境和命令见 [远端开发环境记录](../../REMOTE-DEV-ENV.md)。这是缺陷复现，不是 B01 验收通过。

**架构缺陷**：租户快照键与可信租户 context 由多个调用者重复维护。方法接收 tenantID，看似可以直接调用，实际还有隐藏的调用顺序要求。库内测试预先 WithTenant，绕开了真正的生产入口。

建议在唯一编排处绑定可信租户。至少明确三种输入：无租户 context 且 tenantID 来自可信入口时绑定；已有相同租户时复用；已有不同租户时拒绝。不要删除 GormSource 的隔离检查，也不要用无条件覆盖 context 的临时诊断写法当正式修复。

需要一并检查 WarmUp、EnsureLoaded、Check、RolesFor、ReconcileOnce、HandlePolicyEvent、ValidateToken 和 Authorize。冷加载成功后还须验证过期重载，避免修了启动但运行一段时间再次失败。

2026-11-30 A1 修复已按上述边界落地：`db.BindTenant` 负责三种 context 输入的统一判定，`Snapshot` 与 RPC 入口在可信边界绑定，`GormSource`/`QueryTenant` 隔离检查保留；`GormStateReader` 的无条件覆盖也改为拒绝冲突。真实 DB 集成用例覆盖普通角色冷加载、TTL/显式/对账/MQ 重载与冲突拒绝，正式二进制带种子启动成功。详见 [A1 验收证据](evidence/A1-verification-7e7b41c.md)。本项只关闭启动与 context 断点，不关闭 §3～§5 的准入、限流和错误码问题。

## 3. 准入缺少租户生命周期

证据：internal/tenantadmission/gorm_source.go:25、41、52；internal/tenantadmission/service.go；internal/grpcserver/gorm_state_reader.go:24。

TenantSnapshot 传回配置、地域和版本，没有租户状态。软删除后 Load 返回不存在，Service 的“不存在则默认配置”又将其当成可准入。用户行仍存活，所以用户 active 检查无法补救租户已停用或删除。

**需要的约束**：只有存在且允许认证的租户才能进入用户/会话/策略查询。“已有租户的某段配置缺省”与“租户不存在”必须分开。

建议准入结果包含生命周期状态；空租户、不存在、停用、删除、跨区及存储故障分别保留清晰机器码。状态、配置、地域和安全相关版本变更必须形成一致的缓存失效规则。只有加入 status 字段，但修改 status 时不改变版本，也仍会产生旧状态缓存。

已选定默认规则：身份所属域停用/软删除成功返回后的新认证、兑换、刷新及受保护访问按当前权威状态拒绝，不依赖 5 分钟对账。主库读取或当前版本无法确认时 503；仅已有有效租户的某段配置缺省可用默认值，不存在租户不能默认允许。

平台操作者的身份所属域与被管理租户分别处理：业务租户停用不阻止获准平台主体查询其状态或执行恢复治理；普通业务主体仍不能在停用域认证。平台跨区域操作按受控路由/存储拓扑执行，不能通过目标租户参数绕过身份域准入或地域规则。

## 4. 路由注册时间与限流器注入时间矛盾

证据：handler/router.go:37、40、63；handler/oidc_handler.go:56、101；cmd/auth-service/main.go:125。

构造器先 routes，limiter 此时为空；SetLimiter 只改字段。已注册的 handler 因而保持 no-op。普通登录、SSO、注册、验证码、token 等均需检查，不能只修一个路由。

建议限流器在路由注册前作为必需依赖装配，或让已注册 handler 在请求时正确引用依赖。生产装配错误在启动期暴露，不能自动当成开发模式。测试通过实际生产构造顺序发送 HTTP 请求，不再依赖“源码里出现了 Middleware 字符串”的断言。

远端需验证固定窗口、并发、Redis 故障及多副本共享计数。限流与账号失败锁是不同机制：成功登录请求、不存在账号洪水也必须受限流控制。

## 5. 基础设施错误被映射为凭据失效（N11）

证据：apps/admin-apiserver/internal/auth/middleware.go:72、76、86、137；packages/sdk-js/src/session.ts。

RPC 连接失败和 STATE_UNAVAILABLE 被输出为 HTTP 401。SDK 将 401 用作刷新触发条件，因而系统故障可能变成额外刷新、重试和重新登录；与 03 中 refresh 提前消费问题组合时更危险。

建议统一映射：无效/过期凭据为 401，已认证主体无权限为 403，无法确认状态/上游故障为 503。HTTP introspect、管理中间件、RPC 业务 error_code、SDK 处理需一致。保留“拒绝访问”，同时明确到底应重新登录还是等待恢复。

GetSession 也要检查：server.go:278 将 Redis 查询错误与会话不存在都折叠为 Active=false，未带 STATE_UNAVAILABLE。这是同一错误分类问题，应纳入故障验收。

**2026-11-30 A2 结果**：租户生命周期状态进入 `TenantSnapshot`，`Service` 对不存在/删除/停用/跨区/故障返回独立机器码；状态变更与软删除递增 `policy_version`，旧缓存不再继续放行。限流器改为路由注册前必需依赖，正式 login 第 11 次请求返回 429；admin middleware 与 `GetSession` 按 401/403/503 分类，不再把上游故障当凭据失效。gRPC listen/target 已拆成 `AUTH_GRPC_LISTEN_ADDR` / `AUTH_GRPC_TARGET`，开发配置不保留旧变量兼容。详见 [A2 证据](evidence/A2-verification-6f0defd.md)。平台治理目标租户的独立身份域校验仍留待 B2/D2。

## 6. 远端验收

| 用例 | 准备和动作 | 预期 |
|---|---|---|
| B01 | 空库迁移、种子、原始正式二进制启动 | 成功，不使用 overlay |
| B02 | 按反向启动顺序、重新启动 auth、带租户冷加载 | 始终可正常进入鉴权 |
| B03 | 让缓存过期、主动失效、定时和 MQ 重载 | 重载成功，租户不一致仍拒绝 |
| B04 | 修改租户为停用/删除 | 账密、SSO、授权码兑换、refresh、RPC 均拒绝 |
| B05 | 准入源或 Redis 故障，再恢复 | 503 与 401 分离；客户端保留可重试状态 |
| B06 | login/token 限额为 2，连续/并发超过 2 次 | 超限 429；正确密码也受限 |
| B07 | 两个 auth 实例接同一 Redis | 计数合并，不各自放行两次 |

建议分别提交租户 context 修复、生命周期准入、错误码映射、限流装配，分别记录回归结果。状态/策略的事务和可靠广播与 05 协作处理。
