# A2 修复与验收证据（2026-11-30）

## 范围与结论

A2 关闭了报告 01 的 P1-03（限流注册时序）、P1-08（租户生命周期准入）、N11（基础设施错误误映射 401），并完成报告 06/07 要求的 gRPC 监听与拨号配置分离。正式 auth 二进制在真实 PostgreSQL/Redis/RabbitMQ 环境下可启动；停用租户的登录请求返回 403 `TENANT_DISABLED`；正式 login 路由在默认阈值 10 时第 11 次请求返回 429。租户不存在、软删除、停用、跨区、DB 故障分别保留稳定机器码；admin 侧 401/403/503 三态分离。

**边界**：A2 不关闭 MFA、OIDC、组织数据范围、完整登录、平台治理目标租户的独立身份域校验、MySQL/Kafka、多进程双副本与浏览器验收。`ClearLockout` 仍以请求中的目标租户做准入，平台治理场景需在 B2/D2 与独立平台身份模型一起处理。

## 提交

| 提交 | 内容 |
|---|---|
| `d0112df` | A2 主体实现与回归用例 |
| `1c4a02a` | 限流集成用例 identity 隔离修正 |
| `00f06d3` | 使用合法 IP 作为 limiter client identity |
| `6f0defd` | gRPC listen/target 配置分离，移除旧变量兼容 |

实施分支：`implementation/2026-11-30`。基线提交 `59ea58b`。最终源码 37 个变更文件逐项 SHA-256 与远端 `/opt/iam-dev/repo` 一致；同步前远端文件与基线一致，没有独立改动。

## 实现要点

1. `TenantSnapshot` 增加 `Status`；`GormTenantSource` 使用 `Unscoped` 区分软删除，`LoadVersion` 也能立即发现删除。
2. `Service` 在唯一边界做生命周期判定：不存在 `TENANT_NOT_FOUND`、删除 `TENANT_DELETED`、非 active `TENANT_DISABLED`、跨区 `TENANT_REGION_MISMATCH`、无法确认 `STATE_UNAVAILABLE`；缺失/删除不再回退默认配置，也不因新鲜缓存继续放行。
3. admin `TenantService.Update` 在状态真正变化时递增 `policy_version`；`Delete` 先递增版本再软删除，保证缓存版本对账立即发现权威变更。
4. Router/OIDC 构造时要求非空 limiter，限流中间件在 `routes()` 前捕获真实 Redis 依赖；单元测试使用显式 `ratelimit.NewNoop()`，生产入口不再有 `SetLimiter` 时序缺口。
5. admin middleware 将传输/状态故障映射 503，租户生命周期与策略拒绝映射 403，凭据失效映射 401；`GetSession` 的 Redis 查询错误返回 `STATE_UNAVAILABLE`，不再折叠为会话不存在。
6. `AUTH_GRPC_LISTEN_ADDR` 只用于 auth 监听，`AUTH_GRPC_TARGET` 只用于 admin 拨号。开发阶段不保留 `AUTH_GRPC_ADDR` 兼容；远端 `runtime.env` 已移除旧变量并写入两个新变量。Helm 的 target 由 auth Service DNS 与 gRPC 端口生成。

## 本机验证

- `make test`：通过（原有基础设施依赖用例仍按既有规则跳过）。
- `go vet`（auth/admin/worker/cli/domain/platform/rbac/notify/sdk 及 examples）：无输出。
- 修复前失败证据：A2 新用例在未实现时编译失败或断言失败（admin middleware 401/403/503、tenant status 版本递增）；实现后指定用例全部通过。

## 远端验证

在 `iam-dev shell` 中执行，真实 PG/Redis 由 `E2E_DB_DSN` / `E2E_REDIS_ADDR` 提供；命令与完整输出保存在 `/opt/iam-dev/logs/implementation/A2-verify-00f06d3/tests.log`。

| 组 | 指定用例 | 结果 |
|---|---|---|
| tenantadmission | 生命周期矩阵、删除权威拒绝、真库 GormSource、TTL/版本/失效/DB 故障、memo | `TENANT_EXIT=0`，无跳过 |
| handler | Router/OIDC 路由注册前限流、跨 limiter 实例共享 Redis、构造期 nil 守卫 | `HANDLER_EXIT=0`，无跳过 |
| grpcserver | GetSession Redis 故障、租户准入原因码矩阵、ClearLockout fail-closed | `GRPC_EXIT=0`，无跳过 |
| admin auth | gRPC 故障、STATE_UNAVAILABLE、生命周期码、TOKEN_INVALID 分类 | `ADMINAUTH_EXIT=0` |
| admin service | 状态变更递增版本、同名 region/status 不递增、region 变更递增 | `ADMINSVC_EXIT=0` |

构建与启动：

- `iam-dev build` 退出码 0，三个二进制重建。
- 最终配置分离后再次 `timeout 10 iam-dev auth`：HTTP 404 探测已监听、gRPC TCP 可连接、退出码 124（限时主动终止）；日志 `policy snapshots warmed`、`auth-service started`、`auth-service stopped` 见 `auth-final.log`。
- 停用租户正式入口：`POST /api/v1/auth/login` 带 `X-Tenant-ID: t-a2-http-smoke`，三次均返回 403 `TENANT_DISABLED`（details.status=suspended），见 `http-smoke.log`。夹具已删除。
- 正式 login 限流：同一客户端 IP 连续 11 次，前 10 次按业务校验返回 400，第 11 次返回 429 `TOO_MANY_REQUESTS`，见 `limiter-smoke.log`。

证据目录文件：`tests.log`、`http-smoke.log`、`limiter-smoke.log`、`auth-startup.log`、`auth-limiter.log`、`auth-final.log`。

## 状态清理

- `iam` 与 `iam_verify` 均 14 条 PostgreSQL 迁移；本批未新增 schema。
- A2 创建的租户夹具在两库中剩余 0；auth 进程已由 timeout 正常停止，当前无业务进程运行。
- 基础服务容器 healthy；未使用故障开关或临时 overlay。

## 状态

P1-03、P1-08、N11 与 gRPC listen/target 分离：已在本批边界内修复并验证。B1～G 仍待实现/验证。
