# C3 验收证据（2026-12-01）

批次定义见 [07 实施计划](../07-IMPLEMENTATION-PLAN.md)，规则见
[ADR-0005](../../../adr/0005-persistent-credential-generation.md) /
[ADR-0006](../../../adr/0006-explicit-revocation-scopes.md) /
[ADR-0007](../../../adr/0007-refresh-commit-and-result-recovery.md) /
[专题 03](../03-AUTHENTICATION-CREDENTIAL-LIFECYCLE.md)。服务端接口事实见
[docs/C3-REVOCATION-REFRESH-CONTRACT.md](../../../contracts/C3-REVOCATION-REFRESH-CONTRACT.md)。

## 1. 交付范围与提交

| 提交 | 内容 |
|---|---|
| `7b4c911` | C3 主体：显式撤销范围、权威代际递增、family/会话/单 Token 标记、刷新条件提交与同次结果回取、测试（31 文件） |
| `ab1ede4` | 真库用例补齐客户端认证上下文、C3 契约文档 |

本机分支 `implementation/2026-11-30`，起点 `82a032b`。`.codegraph/`、`.ignore`、
`.workbuddy-ai/`、`graft/` 保持未跟踪，未提交。

## 2. 本机检查

- `make test`：全仓通过；`make lint`（go vet + 前端 typecheck）退出码 0；`git diff --check` 通过。
- 新增/更新的用例：
  - `packages/go/platform/credentialrevocation/scope_test.go`：四类显式 Target 的步骤与不可越界断言。
  - `apps/auth-service/internal/oidc/refresh_commit_test.go`：C23～C29 的准备失败、同次回取、撤销重检、并发冲突、窗口过期、参数绑定。
  - `apps/auth-service/internal/oidc/revocation_test.go`：会话/family 显式标记与跨会话/跨 family 隔离。
  - `apps/auth-service/internal/handler/c3_integration_test.go`：真实 PG/Redis 端到端矩阵。

## 3. 远端同步与构建

- 同步前对 31 个目标文件逐项 SHA-256 与本机基线 `82a032b` 比对，**0 处独立改动**。
- 旧源码 27 份、三个二进制与 `iam_verify` dump 保存在 `/opt/iam-dev/backups/C3-20261201/`。
- 同步后 31 个文件 SHA-256 与本机 HEAD `ab1ede4` **逐项一致**（`SHA_OK=31 SHA_BAD=0`）。
- `/opt/iam-dev/bin/iam-dev build` 退出码 0。二进制摘要见
  `/opt/iam-dev/logs/implementation/C3-20261201/binaries.sha256`：
  - auth-service `1629a8e1…cac0194`
  - admin-apiserver `ca04ffd2…d9b4512b`
  - worker `5702aaea…6f71`（与 C2 相同，本批未改 worker）

## 4. 真实 PostgreSQL / Redis 验收

日志目录：`/opt/iam-dev/logs/implementation/C3-20261201/`。
`B1_DB_DSN` 指向 `iam_verify`（18 条迁移），`B1_REDIS_ADDR=127.0.0.1:6379`。

| 执行 | 命令 | 结果 |
|---|---|---|
| 1 | `go test ./internal/handler -run TestC3RealDependencies -count=1 -v` | PASS，`c3-real-first.log` |
| 2 | 同上第二次 | PASS，`c3-real-second.log` |
| 3 | `go test ./internal/oidc -run TestC3 -count=1 -v` | 7 个用例全 PASS，`c3-unit.log` |
| 4 | `go test ./... -count=1`（真实 DB/Redis） | auth-service 全部 21 包 PASS，`full-suite-real.log` |

`TestC3RealDependencies` 的分阶段断言：

1. **C16/C17/C22**：默认 `/api/v1/sso/logout` 后，来源会话的 Access/Refresh 失效，
   另一设备的会话与 Refresh 仍可用，账号 `credential_version` 未变。
2. **C18/C06**：显式 `/api/v1/sso/logout-all` 后权威代际 1→2，旧代际 Access 被拒绝。
3. **C08**：全局下线前签发、带正确 PKCE 的 code 不能兑换新 Token。
4. **C24/C28**：带 `request_id` 的刷新在 30 秒内重试取回同一组凭据；
   先退出会话再回取则拒绝，缓存结果不能绕过撤销。
5. **C19**：一条 family 的 Refresh 重放只终止该链，另一 family 继续可用。
6. **C20**：单 Token 撤销只影响获准 JTI，同账号新会话不受影响。

单元矩阵另覆盖：C23 准备/签名失败不消费旧 Token（503 后可正常轮换）、
C25 回取时重检会话撤销、C26 不同请求 ID 并发返回可识别冲突且不签名分支、
C27 结果过期明确报错、C29 同 ID 不同参数不能共享结果且确认重放只作废 family、
C30 无 `request_id` 的普通 OAuth 客户端正常轮换（由全量与 C1 回归覆盖）。

未执行真实浏览器、真实外部 IdP、MySQL/Kafka、多副本并发进程与完整 E2E；
它们不属于本批边界。

## 5. 正式二进制启动

`timeout 40 /opt/iam-dev/bin/iam-dev auth`：HTTP
`GET /.well-known/openid-configuration` 2 秒内 200；日志含
`policy snapshots warmed tenants=2`、`auth-service started`、
`addr=127.0.0.1:8080 grpc_addr=127.0.0.1:18090 db_driver=postgres`；
gRPC health 探针返回 `SERVING`；限时退出码 124。证据：
`production-auth-start.log`、`discovery.json`、`grpc-health.log`、`production-auth-exit.txt`。

## 6. 验收过程中的失败与修正

- 首次真库用例因 `flow.Exchange` 需要客户端认证上下文而返回
  `invalid_client`；测试补齐 `WithClientAuthentication` 后两次执行均通过（`ab1ede4`）。
- 提交状态机首次实现时，进程内后端与 onetime 存储是两份独立状态，导致第二次轮换
  找不到新 refresh 记录；改为提交时同步写回并补 `Seed` 后 C1/C3 轮换回归通过。
- 旧用例中关于「iat 时间比较」和「UserID 即全局撤销」的断言按 C3 规则改写；
  原始失败证据与对应提交保留，最终指定矩阵无跳过。

## 7. 最终状态与边界

- PG：`iam`/`iam_verify`/`iam_c1_migration` 各 18 条迁移，本批未新增 schema；
  MySQL profile 未接线，`iam_b3_migration` 仍为 17 条旧快照。C3 夹具租户/应用剩余 0。
- Redis：C3 相关 `iam:sso:*`、`iam:oidc:refresh:*`、`iam:token-revoked:*` 等测试键清理为 0；
  仅保留既有的 `iam:lockout:t-bootstrap:id:nobody` 非本批键（见 `final-state.txt`）。
- 进程：auth 由 timeout 正常停止，无 8080/8081/18090 监听；admin/worker 未运行；无故障开关。
- **未完成边界**：SDK/前端接入 `request_id` 与 `logout-all` 属 E1；资源端保证检查属 D/G；
  Back-Channel Logout 属 E2；Kafka、真实 IdP、浏览器与完整部署验收属 G。
  平台管理员完整 MFA 首登、外部身份绑定仍属 C2/C4 的后续接线范围。
