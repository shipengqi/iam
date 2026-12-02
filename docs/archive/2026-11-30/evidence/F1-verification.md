# F1 验收证据：可靠 outbox 交付与审计生产接线

日期：2026-12-01。批次：F1。前序边界：E2 已完成；本批不宣称 F2/G 完成。

## 1. 源码基线与同步

- 本机分支 `implementation/2026-11-30`。接手基线 `a45daca`；本批提交依次为 `2178db2`（relay/审计主体）、`2acfd2f`（SSO 登录审计与 outcome）、`b1a7a16`（relay 租户隔离与契约）、`c4768e3`/`df3ee2a`（RabbitMQ 旧队列兼容）、`0b8cf62`（逐实例提示日志）、`0e5f7a7`（夹具与提示探针）、`1a13e50`/`503db16`（重试队列 TTL 命名）。
- 本批相对接手基线共 25 个源码/迁移/测试文件同步到远端；最终逐项 SHA-256 `checked 25 mismatches 0`。同步前按基线核对 22/25 个当时文件，远端无独立改动；新增文件远端不存在。
- 远端备份：`/opt/iam-dev/backups/F1-20261201/`（原源码 tgz、三个旧二进制、PG iam / iam_verify dump、MySQL iam_c4_migration dump，0600）。
- 最终正式二进制摘要见 `/opt/iam-dev/logs/implementation/F1-20261201/binaries-final.sha256`：auth `b0a8d3a8…`、admin `5725a904…`、worker `cf6671c9…`；重建退出码 0。

## 2. 迁移与配置

- 新增 `000022_reliable_event_delivery`（PG/MySQL 各 up/down），建立 `outbox_dead_letters`。
- PG `iam` 与 `iam_verify` 各 21 条迁移；MySQL `iam_c4_migration` 22 条。两库均执行过 down→up 并确认最终表存在；PG 原缺 `000013` 未补造，MySQL 业务 profile 仍未接线。
- 运行配置未改动/上传；凭据保留在 `/opt/iam-dev/config` 的 0600 文件。

## 3. 指定用例与第二次执行

远端脚本 `/tmp/f1-verify.sh`，原始日志 `/opt/iam-dev/logs/implementation/F1-20261201/`。最终 `F1_VERIFY_FAIL=0`，`go_full_exit=0`。

| 用例 | 环境 | 结果 |
|---|---|---|
| `TestF1OutboxWriterRelayAndDLQ` | PG iam_verify / MySQL iam_c4_migration，各两次 | PASS，重试标记、二次发布、死信保留原信封与 attempts；无 SKIP |
| `TestF1RelayLeaseIsExclusive` | PG iam_verify，两次 | PASS，第二 relay 看不到被租约占用的行 |
| RabbitMQ/Kafka 适配器指定单测 | 注入 channel/writer/reader，两次 | PASS；confirm/return、DLQ、退避、Kafka 不越过失败 offset |
| `TestDispatchDomainChangeAsAudit` / `TestF1LoginAudit…` | worker/handler，两次 | PASS；UoW actor/target 映射与审计失败 503 |
| `TestF1OutboxRelayWithRealRabbitMQ` | 真 PostgreSQL + 真 RabbitMQ | PASS；confirm 后标记 published，事件被订阅端收到 |
| 全量 Go 套件 | 真 PG/Redis 用例 + 单元测试 | `go_full_exit=0` |

失败与修正均保留原始日志：早期目录含 `/opt/iam-dev/logs/implementation/F1-20261201/` 同批同名日志的覆盖版本；最终指定日志无 SKIP。本机 `make test`、`make lint`、`git diff --check` 退出码均为 0。

## 4. 正式进程验证

远端脚本 `/tmp/f1-prod.sh`，最终 `F1_PROD_FAIL=0`。同时运行正式 worker 与两个正式 auth（`f1-prod-a`/`f1-prod-b`，8080/8082、18090/18091），DB 为 iam_verify，MQ_DRIVER=rabbitmq。

- `TestF1ProductionAuditFromLogin` PASS：真实 SSO 登录 → 持久 outbox → relay publish → worker 审计落库；tests 校验 actor/target/outcome、事件 ID 与 outbox 的 `published_at`，重复 event_id 受唯一索引拒绝。
- 通过确认型发布向 `policy` 主题投递提示；两个 auth 日志各出现一次 `policy hint received`，即 `policy_hints auth-a=1 auth-b=1`，证明每个副本独立收到提示而非同组竞争。
- `rabbitmqctl list_queues` 显示 `iam:policy:hint:f1-prod-a`、`iam:policy:hint:f1-prod-b` 与 `iam:dead`；auth 停止后两个提示队列随 exclusive/auto-delete 消失，8080/8082/18090/18091 均已释放。
- 原始日志：`prod-worker.log`、`prod-auth-a.log`、`prod-auth-b.log`、`prod-audit.log`、`prod-policy-publish.log`、`prod-queues.log`。

## 5. broker 故障与恢复

远端脚本 `/tmp/f1-outage.sh`，最终 `F1_OUTAGE_FAIL=0`。

1. 停止 RabbitMQ 后向 iam_verify 提交一条 audit outbox 事实：`pending_while_broker_down=1`，业务写不依赖 broker。
2. 重启 RabbitMQ 与 worker：`after_restart_delivered=1 published=1`。
3. 原始日志：`outage-broker-stop.log`、`outage-insert.log`、`outage-broker-start.log`、`outage-worker.log`。

## 6. 已修正的实现/验证问题

- 测试早期因 relay 全局统计与跨租户抢占误判，新增 `Relay.TenantID` 用于租户隔离/定向重驱；生产默认仍全局服务。
- `TestRabbitMQIntegration` 暴露旧队列参数不可原地修改；工作队列改为无 DLX 参数，重试队列名纳入 TTL，避免 `MQ_RETRY_DELAYS_MS` 变化触发 PRECONDITION_FAILED。
- MySQL 验证库 down/up 与 PG iam_verify 重建后最终表存在；早期残留 10 条 b1_ 审计夹具和同名测试队列已清理。
- 全量套件曾因缺少 `B1_REDIS_ADDR` 让旧 C2/C3/C4 真库用例失败；补 Env 后 `go_full_exit=0`。这些失败保留在对应历史日志中，不记作通过。

## 7. 明确边界

- Kafka 失败 offset 仅按注入 writer/reader 的适配器级测试验证；环境未安装 Kafka，不冒充真实 broker 验收。
- N08 的并发链头竞态、消费收据同事务、Webhook 独立投递与可信检查点留给 F2；哈希链不宣称防数据库管理员重写。
- 未执行真实浏览器、真实外部 IdP、Kafka/MySQL 业务 profile、多副本完整权限矩阵与最终部署；完整 G 未验收。
- F1 通过不代表 IAM 全部功能完成。
