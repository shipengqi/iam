# E2 验收证据（2026-12-01）

源码分支 `implementation/2026-11-30`，业务提交 `c3e0fe3`、`e614d2b`、`0c3d323`；契约见
[E2 登出与 Back-Channel 契约](../../../contracts/E2-LOGOUT-BACKCHANNEL-CONTRACT.md)。原始日志和脚本在
`/opt/iam-dev/logs/implementation/E2-20261201/`；备份在 `/opt/iam-dev/backups/E2-20261201/`。

## 1. 源码、构建与同步

- 同步前：9 个已有文件 SHA-256 与 `8adf73c`（E1 文档提交）基线一致，12 个新文件不存在；无远端独立改动。
- 备份：`original-source.tgz` 含原 9 个文件；最终 21 个代码/SQL/测试文件逐项
  `sha256sum -c` 通过（`source-sha.txt`、`source-check.log`）。
- `iam-dev build` 两次退出码 0。最终摘要见 `binaries-final.sha256`：
  auth-service `21e9fb28…`、admin-apiserver `7253ff43…`、worker `50f65a32…`。
- 本机 `make test`、`make lint`、`git diff --check` 均退出 0。

## 2. 迁移与配置

- 新增 `000021_backchannel_logout`（PG/MySQL up+down）：`apps.back_channel_logout_uri` 与
  `apps.back_channel_logout_session_required`。
- PostgreSQL `iam` 与 `iam_verify` 各 20 条 up 迁移，两库列类型分别为 `character varying(2048)` /
  `boolean`；MySQL `iam_c4_migration` 21 条，列类型为 `varchar(2048)` / `tinyint(1)`。
  日志见 `migrations/pg-dev.log`、`migrations/pg-verify.log`、`migrations/mysql.log`、`migrations/mysql-columns.log`。
- 运行配置未改动；生产验证时仅对被测进程加 `BACKCHANNEL_RETRY_BASE_MS=100` 和高限流阈值，配置文件保持原样。

## 3. 真库与真实 Redis 指定矩阵（PG / MySQL 各两次）

`/tmp/e2-verify.sh` 最终 `E2_VERIFY_FAIL=0`：

| 检查 | 结果 |
|---|---|
| PostgreSQL `iam_verify` `TestE2BackchannelRegistrationRealDependencies` 第一/第二次 | PASS / PASS |
| MySQL `iam_c4_migration` 同用例第一/第二次 | PASS / PASS |
| 真实 Redis `TestE2BackchannelRealRedis` 第一/第二次 | PASS / PASS |
| auth/admin 全量 Go 测试 | PASS |
| `pnpm -r typecheck` | PASS |

登记用例覆盖：创建时写入精确 BC URI 与 sid-required、读回持久化、带 fragment 的 URI 被拒绝、显式更新空串/false 可清除。
Redis 用例覆盖：真密钥签名、首次 503 后重试成功、稳定 `jti` 去重（第二次登出不新增事件）、
RP 用 JWKS 验签、队列排空（`pending=active=failed=0`）。

## 4. 正式进程与独立 RP 登出

`/tmp/e2-prod.sh` 在独立会话启动正式 auth（8080/18090）与 admin（8081）二进制；
`production-final-accepted/` 记录：

- Discovery 200 且 `backchannel_logout_supported` / `backchannel_logout_session_supported` 均为 true；
  管理应用路由无 token 返回 401。
- `TestE2ProductionLogout` 两次 PASS 无 SKIP：通过同一 `AppService` 的路径登记 public RP；
  正式 auth 上完成两次独立浏览器登录→PKCE→code→ID Token；对第一会话调用
  `/oauth2/end_session`，使用 `client_hint` 与含 `&/#`/中文的回调 `state`；
  302 回到逐字登记的回调并原样回传 state；第一会话 access token 立即 401，
  第二独立会话 access token 仍 200；本地 RP 收到首次 503 后的重试，两个 logout token
  验签通过且 `jti` 一致；队列排空。
- C1 独立 RP 与 E1 新客户端登录回归各一次 PASS 无 SKIP。
- 两进程 TERM 退出码 0；8080/8081/18090 已释放，无残留应用进程。

## 5. 失败与修正记录（原始日志保留）

1. 首轮 Redis 用例只收到 1 次投递：`finishScript` 没有把 `retrying` 作业重新加入 pending 队列。
   修正为除 `delivered`/`failed` 外一律回队，见 `e614d2b`。
2. 重跑出现 0 次投递：`t.Cleanup` 执行前 `defer rdb.Close()` 已关闭连接，旧状态键残留导致
   `SETNX` 不再排队；改为在 cleanup 内用 `KEYS` 确定性删除并最后关闭连接。原始失败日志在
   `redis-backchannel-first.log`/`redis-backchannel-second.log` 与 `redis-backchannel-*.log`。
3. 生产用例首轮断言方向写反：重试本应复用同一 `jti`，测试却要求唯一。修正后两次 PASS，
   诊断与最终日志分别保留在 `production-diag/` 与 `production-final-accepted/`。
4. 一次 SSH 连接在同步时重置，连通性检查后重连成功；源码摘要确认无部分写入。

最终指定矩阵无跳过；上述失败目录未删除。

## 6. 清理与边界

- 测试夹具使用 `dbtest.New` 的随机 `b1_` 租户，E2 自建 apps 与 Redis 会话/客户端索引按 tenant 清理；
  `iam:bc:*` 在每次 Redis 测试后清空。正式进程验证后端口无监听。
- 本批关闭 N20 的指定边界：精确登出回调、`client_hint`/`state`、会话级撤销、RP 本地会话删除与重复通知幂等。
- 真实浏览器、真实外部 IdP、Kafka/审计链、MySQL 业务 profile、多副本完整矩阵与最终部署不属于本批。
  Back-Channel 通知是通知语义；未接入通知或未实时查询 IAM 的 RP 不能声称本地会话同步失效。
