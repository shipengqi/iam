# A1 修复与验收证据（2026-11-30）

## 范围与结论

A1 只关闭 P0-01 中“生产入口未统一提供租户 context”的启动/冷加载/重载断点。修复后在真实 PostgreSQL/Redis/RabbitMQ 环境下，原始正式二进制可带种子启动，普通 viewer 角色的真实策略夹具可冷加载、TTL 重载、显式失效、定时对账和 MQ 事件重载，冲突租户被拒绝。**这不表示 MFA、OIDC、组织范围、生命周期准入或完整登录链路已验收。**

## 提交与源码同步

| 项 | 值 |
|---|---|
| 实施分支 | `implementation/2026-11-30` |
| 审查源码基线 | `3a67f5d2e2208680d177a89876060877b81357a7` |
| 文档基线 | `6de3d39c8a3e3187cc35207556ae96c108ed9b94` |
| 接手记录证据 | `ebc637c0143caf59c7365c64a3cc0bfa3a09a2a4` |
| A1 修复提交 | `ee6853b9292b6c2edabc30c440e4abeba0b256b3` |
| 集成测试修正 | `7e7b41cb1e43aad1e90768ae57e5bd79a53d9922` |

同步前逐项比对 8 个即将覆盖的源码文件，远端 SHA-256 与文档基线提交完全一致，确认远端没有独立改动。随后用 `git archive HEAD apps/auth-service packages/go/platform/db` 同步 10 个变更/新增文件，逐项 SHA-256 一致。`.codegraph/`、`.ignore`、`graft/` 及凭据/配置未上传。

## 修复内容

1. `db.BindTenant(ctx, tenantID)` 成为可信租户绑定点：无租户则绑定、相同租户复用、不同租户返回 `ErrTenantMismatch`、系统豁免 context 拒绝。
2. `policysnapshot.Snapshot` 的 `WarmUp`/`EnsureLoaded`/`Check`/`RolesFor` 统一经该绑定点；`GormSource.checkTenant` 与 `QueryTenant` 隔离检查保持不变。
3. `ValidateToken`/`Authorize` 在验签与租户一致性通过后绑定，再传给准入、状态读取和策略快照。
4. `GormStateReader` 把无条件 `WithTenant` 改为 `BindTenant`，不再静默覆盖已有租户。
5. 单元测试覆盖三种 context 输入和 RPC 冲突拒绝；真实 DB 集成测试按生产构造顺序验证全链路，使用普通 viewer 角色夹具而非 superadmin。

## 本机检查

- `make test`（全部 GO_PKGS）：通过；非指定用例仍按原实现跳过基础设施依赖测试。
- `go vet`（全部 GO_PKGS）：通过，无输出。
- 修复前失败证据：`TestAuthorizeUsesTokenIdentity`、`TestAuthorizeRejectsConflictingTenantContext`、`TestValidateTokenBindsAndRejectsTenantContext` 均失败；`db.BindTenant` 未定义。修复后全部通过。

## 远端命令与结果

在 `iam-dev shell` 中执行（通过 `E2E_DB_DSN` 指向 `iam_verify`，不打印凭据）：

~~~sh
go test ./apps/auth-service/internal/policysnapshot -run TestProductionWiringWarmupColdLoadAndReload -v -count=1
go test ./packages/go/platform/db -run TestBindTenant -count=1
go test ./apps/auth-service/internal/grpcserver -run "TestAuthorizeUsesTokenIdentity|TestAuthorizeRejectsConflictingTenantContext|TestValidateTokenBindsAndRejectsTenantContext" -count=1
~~~

结果：三项均 `ok`，指定用例无跳过。日志：`docs/archive/2026-11-30/evidence/A1-integration-7e7b41c.log`（远端 SHA-256 `905d8dd7d08193e47222ff5cd50dfa2b09864f00708782cf890c843d05d5031f`）。

真实 DB 集成用例覆盖：生产构造顺序下 `WarmUp(context.Background())`；viewer 普通角色冷加载与 GET 允许/DELETE 默认拒绝；冲突 context 拒绝；TTL 过期重载；显式失效重载；`ReconcileOnce` 定时重载；`HandlePolicyEvent` MQ 事件重载。用例创建的用户和绑定在 `iam_verify` 中已清理，复查 `u-a1-viewer-%` 与 `rb-u-a1-viewer-%` 剩余均为 0。

构建与启动：

~~~sh
/opt/iam-dev/bin/iam-dev build
timeout 45 /opt/iam-dev/bin/iam-dev auth
~~~

- `build` 退出码 0，`auth-service`、`admin-apiserver`、`worker` 均重新生成。
- `auth` 退出码 124（限时检查主动终止，非缺陷退出）；此前原始基线退出码为 1。
- 运行期间 HTTP `127.0.0.1:8080/` 返回 404（服务已监听），gRPC `127.0.0.1:18090` 可连接。
- 启动日志：`docs/archive/2026-11-30/evidence/A1-auth-startup-7e7b41c.log`（远端 SHA-256 `7c47371efb46c799b839041d06f808bc6a2d8df77eb5af92d844893b93be433d`）。出现 `policy snapshots warmed tenants=1` 与 `auth-service started`，随后优雅关闭。

## 失败、跳过与边界

- 首次远端集成运行暴露测试自身两处问题：清理顺序导致 “database is closed”，以及定时+MQ 重载次数断言写为 3（实际为 2）。已修正并复跑通过；失败夹具已手工清理。
- 本批未运行完整浏览器登录、真实外部 IdP、MySQL/Kafka、多副本或完整 E2E；这些属于后续批次。
- 原始失败日志保存在 `/opt/iam-dev/logs/implementation/A1-baseline-20261130/`，未被新证据覆盖。

## 状态

P0-01 / A1：已修复并验证（限本批边界）。A2（生命周期准入、错误码、限流装配）及 B1～G 仍待实现/验证。
