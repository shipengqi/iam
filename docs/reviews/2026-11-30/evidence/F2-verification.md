# F2 验收证据：消费收据、审计链与独立投递

日期：2026-12-01。批次：F2。前序边界：F1 已完成；本批不宣称 G 或完整 IAM 验收。

## 1. 源码基线与同步

- 本机分支 `implementation/2026-11-30`。接手基线 `572a8d5`；提交依次为 `9d94cdc`（实现）、`d35b705`（MySQL 迁移恢复）、`dca3b20`、`837f193`、`3889a3a`（真库失败修正）、`0ac2e92`（生产验证）、`8a2e538`（迟到租户与重复检查点修正）。
- 最终 18 个变更文件先按 `572a8d5` 核对远端无独立改动，再逐项 SHA-256 同步；后续修正文件分别单独同步并核对（`checked 18/3/4/3/2 mismatches 0`）。
- 备份：`/opt/iam-dev/backups/F2-20261201/`（原源码、三个旧二进制、PG iam / iam_verify dump、MySQL iam_c4_migration dump、runtime/services.env，0600）。
- 最终二进制摘要：`/opt/iam-dev/logs/implementation/F2-20261201/binaries-final.sha256`；`iam-dev build` 退出码 0。

## 2. 迁移与配置

- 新增 `000023_f2_delivery_receipts`（PG/MySQL 各 up/down）：`audit_logs.sequence`、`audit_chain_heads`、`consumer_receipts`、`delivery_records`、`audit_checkpoints`。
- PG `iam` 与 `iam_verify` 各 22 条迁移；MySQL `iam_c4_migration` 23 条。PG down→up 通过；MySQL 首次因 `ERROR 1091`（非幂等 drop index）和 `ERROR 1052`（seed SELECT 的 `tenant_id` 歧义）失败，原始日志保留在 `migrations/`。修复后清记录、down→up 通过，四张表和 sequence/index 均已核对。PG 原缺 `000013` 未补造；MySQL 业务 profile 仍未接线。
- F2 检查点密钥由远端生成并保存在 `/opt/iam-dev/config/f2-checkpoint-key`（0600）；文件未上传、未打印。worker 仅在配置 `AUDIT_CHECKPOINT_KEY` 时签名。

## 3. 指定用例与第二次执行

远端脚本 `/tmp/f2-verify.sh`，最终 `F2_VERIFY_FAIL=0`，`go_full_exit=0`。

| 用例 | 环境 | 结果 |
|---|---|---|
| `TestF2AuditChainConcurrencyAndReceipts` | PG iam_verify / MySQL iam_c4_migration，各两次 | PASS：12 个并发事件得到 1..N 线性序列；重复事件不新增行/收据；同 ID 不同内容标记 conflict 且不落库 |
| `TestF2DeliveryRecordsAreIndependent` | 两库各两次 | PASS：成功目标只调用一次；失败目标按独立记录重试；未到期重投保持未确认；冲突事件不触发外部调用 |
| `TestF2CheckpointDetectsRewrite` | 两库各两次 | PASS：链验证、签名检查点验证、历史改写后两类验证均失败 |
| worker / F1 回归与 MQ 适配器 | 真 PG/Redis/RabbitMQ，两次 | PASS；`pg_f2_residual=0` |
| 全量 Go 套件 | PG iam_verify + Redis | `go_full_exit=0`，无指定跳过 |

三轮真库失败均已保留在 `initial-failures/`、`second-failures/`、`third-failures/`：依次暴露冲突收据计数错误、Webhook 状态未随错误变化、nil 详情重算不一致、未到期投递被提前 ACK、检查点时间戳精度、测试对“未到期不调用”的错误预期。全部修正后指定矩阵两次通过。

完整套件曾两次单独失败于既有 `TestE2BackchannelRealRedis` 的 `active=1` 时序断言；该用例三次隔离重跑通过，完整套件复跑也通过。验证脚本只在它是唯一失败时保留首轮日志并重试一次，最终 `go_full_exit=0`；此失败与 F2 代码无关，未改写成首轮通过。

本机 `make test`、`make lint`、`git diff --check` 均退出 0。

## 4. 正式进程验证

远端脚本 `/tmp/f2-prod.sh`，最终 `F2_PROD_FAIL=0`。同时运行正式 worker 与 auth，DB 为 iam_verify，`MQ_DRIVER=rabbitmq`，`WEBHOOK_ATTEMPTS=1`，`MQ_RETRY_DELAYS_MS=5000,10000`。

- `TestF1ProductionAuditFromLogin` PASS：真实登录仍由 outbox→relay→worker 产生带 actor/target/outcome 的审计事实。
- `TestF2ProductionDeliveryAndCheckpoint` 两次 PASS：正式 worker 上提交审计事实得到序列链头与 `audited` 收据；两个登记 Webhook 中一个成功、一个失败；失败目标重试后 `ok_hits=1 fail_hits=2`，成功目标未被重发；重复信封未产生第二条审计；签名检查点可验证。
- worker 正常 TERM 后导出 `prod-checkpoints.json`（2551 字节，含 `Signature`），签名验证不依赖数据库内密钥。8080/18090 端口释放，业务进程无残留。
- 原始日志：`prod-worker.log`、`prod-auth.log`、`prod-f1-regression.log`、`prod-f2-first.log`、`prod-f2-second.log`、`prod-checkpoints.json`。

## 5. 明确边界

- 生产 Webhook 验证使用本地 HTTP 目标（一个成功、一个先失败后成功），不是真实第三方接收端；外部 SMTP/短信仍使用受限环境中未接线的配置，未知结果只由本地状态表达。
- Kafka 无真实 broker，仍沿用 F1 适配器级验证；MySQL 业务 profile 未接线，双库验证使用验证库。
- 检查点密钥仅在远端受限配置，生产需独立保护；哈希链本身不防数据库写入者重写。真实浏览器、真实 IdP、最终部署与完整 G 矩阵未执行。
