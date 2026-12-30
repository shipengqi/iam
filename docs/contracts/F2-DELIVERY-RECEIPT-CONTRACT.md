# F2：消费收据、审计链与独立投递契约

本文件记录 F2 批次的服务端契约与保证边界。规则来源：[ADR-0011](../adr/0011-transactional-events-and-authoritative-policy.md)。真实验收已于 2026-12-01 完成。

## 1. 消费收据

- `consumer_receipts.event_id` 是全局稳定消费键。收据指纹覆盖完整 MQ 信封（ID、类型、租户、payload、时间），不取客户端自报身份。
- 审计入口在**同一个主库事务**中锁定租户链头（`audit_chain_heads`）、插入 `audit_logs`、更新链头并写收据。通知和 Webhook 的收据与首轮投递记录也在同一事务中创建。
- 投递计划按事件锁定 `consumer_receipts` 收据行：同一事件的并发计划串行，不同事件不互相阻塞，也不再锁 `tenants` 租户行。目标集合为空且已有匹配收据、无待重试投递记录时走只读快路径；遗留 pending/failed/unknown 记录仍进入计划并取消，缺失或冲突收据仍走加锁认领。
- 相同 event_id + 相同内容：视为已成功处理，确认投递，不重复落库或重复调用外部目标。
- 相同 event_id + 不同内容：把原收据标记为 `conflict` 并确认当前投递；不覆盖已落事实，不无限重试，也不触发任何新的外部副作用。收据与日志可供调查。
- 租户行不存在时（例如开发夹具已清理但消息迟到）不阻塞：链头行仍是该租户的权威互斥点，审计事实可以继续落库。

## 2. 审计链与检查点

- 每个租户有独立 `audit_chain_heads`：`sequence` 单调，`head_hash` 是最后一条规范链节点。锁定链头、分配 `sequence`、写审计行、更新链头、写收据在同一事务中完成。
- `audit_logs(tenant_id, sequence)` 唯一；同一租户并发不同事件产生 1..N 的线性序列，并发重复事件不产生第二行或第二个序号。
- `AuditHash` 的输入为前序 hash、事件 ID/租户/操作者/动作/目标/结果/IP/UserAgent/时间/规范化详情。新行使用带版本域分隔与长度前缀的结构化哈希；历史行兼容旧拼接规则（含空详情 JSON `null` 与 F2 起统一为 `{}` 两种），验证器按 v2 → v1 `{}` → v1 `null` 依次尝试。
- `AuditChain.Verify`、`VerifyWithCheckpoint`、`VerifyIncremental`、`ExportCheckpoint` 与 `VerifyCheckpoint` 在可重复读事务内读取一致快照。`Verify` 与 `VerifyCheckpoint` 始终从序列 1 重算；分叉、缺号、改写内容或链头漂移都会失败。
- 管理端 `Verify` 使用 `VerifyWithCheckpoint` 在一个快照内只扫描整链一次，并在扫描中捕获检查点序列处的规范哈希，再核对最新检查点签名；不再先整链再重复扫描检查点前缀。响应语义固定：`sequence`/`head_hash` 始终是当前已核对的链头；`checkpoint_verified` 表示检查点签名与对应前缀哈希均通过；`checkpoint_sequence`/`checkpoint_hash` 单独返回检查点，不用检查点覆盖链头。无检查点仍返回链有效且 `checkpoint_verified=false`；检查点签名或前缀哈希不匹配返回 `valid=false` 与原因。
- `VerifyIncremental` 与已有检查点时的 `ExportCheckpoint` 以最新已签名检查点为可信锚点：先核对锚点前缀结构（`sequence` 1..N 行数完整、锚点行存储哈希等于检查点哈希），再从检查点哈希重算 N+1..链头后缀并核对链头。签名缺失或不匹配时 fail-closed，不退回全量或忽略签名；无检查点时退回从序列 1 的完整校验。增量路径信任已签名检查点对前缀内容的背书，前缀内容改写仍由完整 `Verify` / `VerifyWithCheckpoint` / `VerifyCheckpoint` 检出。
- `AuditChain.ExportCheckpoint` 在验证链后签名当前链头，写入 `audit_checkpoints` 并可由 worker 在关闭时导出为独立 JSON 文件。签名内容是租户、序号、链头和微秒精度时间；同一链头重复导出只生成新的有效签名，不视为冲突。
- `AuditChain.ExportAllWithTimeout` 为每个租户单独设置超时预算，不共享整批截止时间；单个租户失败（篡改、超时等）不会阻止其他租户继续导出，已成功的检查点仍返回，错误聚合返回。worker 周期/关闭导出使用 `AUDIT_CHECKPOINT_TIMEOUT_MS` 作为每租户预算。
- 签名默认使用 `AUDIT_CHECKPOINT_KEY`（标准 Base64，至少 16 字节，生产建议 32 字节）的 HMAC-SHA256。**密钥必须存放在数据库之外的受限配置中**。哈希链只证明给定链头下的一致性；只有密钥未被数据库写入者取得时，检查点才能发现历史重写。

## 3. 通知与 Webhook 的独立投递

- `delivery_records` 的幂等键是 `event_id + kind + target_key`。Webhook 的 target_key 含订阅 ID 与登记 URL，URL 变更视为新目标；邮件/短信的 target_key 由渠道、收件人和模板哈希生成，不把明文收件人写入投递表。
- 首轮处理为每个目标写一条 `pending` 记录。目标成功写 `succeeded`，失败写 `failed` 并计算下次尝试时间；SMTP/短信网关超时等无法确认外部结果写 `unknown`，明确表示可能重复、不宣称一次送达。
- 重投时只处理未 `succeeded` 且已到下次尝试时间的目标。成功的订阅不再被其他订阅的失败带动重发；没有到期目标但仍有未完成目标时，消费返回错误以保持 MQ 消息未确认，避免提前 ACK 丢失事件。
- Webhook 继续以 HMAC-SHA256 签名，并新增 `X-IAM-Event-ID`；`X-IAM-Delivery` 为 `<subscription-id>:<event-id>`。接收方必须按该键显式去重，因为外部投递仍是至少一次语义。
- 投递走 worker 专用出网客户端，边界对外可见：单次投递（建连、TLS、发送、读完响应）上限 10s；不跟随重定向，3xx 视为本次投递失败，接收方必须直接返回 2xx；响应体最多读取 64 KiB 后丢弃。目标在拨号期必须解析为公网地址，环回、私有、链路本地、CGNAT、保留段与云元数据地址一律拒绝且不建立连接——写入期校验只看得到字面量，解析结果只有这里能拦。

### 3.1 Webhook 事件订阅矩阵

Webhook 订阅只接受下表“支持”的事件；`*` 表示全部可投递事件，`audit.*` / `domain.*` / `webhook.*` 前缀只匹配表内事件。管理台选项与后端白名单一致，未知或不可投递事件在创建/更新时返回校验错误。

| 事件类型 | 生产者与 topic | 订阅者与投递语义 | Webhook 订阅 |
|---|---|---|---|
| `audit.logged` | UoW 审计事实、`notify.AuditPublisher` 登录审计，topic `audit` | worker 落审计行后按订阅 fanout；至少一次，按 `event_id` 收据去重，失败按投递台账重试 | 支持 |
| `domain.changed` | UoW 业务事实（未提供显式审计载荷时），topic `audit` | worker 投影审计行后按订阅 fanout；去重与重试同上 | 支持 |
| `webhook.deliver` | 管理端 `WebhookService.Test`，topic `webhook` | worker 按载荷 `webhook_id` 解析订阅后单播；仅用于测试投递 | 支持（显式测试） |
| `policy.changed` | UoW 策略提示、管理端 `PolicyEventPublisher`，topic `policy` | auth-service 策略快照失效提示；worker 不订阅 | 不支持 |
| `user.changed` | 管理端 `UserEventPublisher`，topic `user` | 当前无消费者；worker 不订阅 | 不支持 |
| `notification.send` | `notify.Notifier` / 账号恢复流程，topic `notification` | worker 只发送邮件/短信；载荷含收件人与正文，不进入 Webhook fanout | 不支持 |
| `branding.changed` / `jwks.rotated` | 无生产者与消费者 | 仅保留事件常量，不提供订阅 | 不支持 |

历史订阅即使包含 `*` 或已下线事件，通知事件也不会被 fanout 到 Webhook；`notification.send` 等不可投递类型在 worker 中不会被当作成功消费或投递。

## 4. 运营状态保留与清理

- worker 的保留清理任务按 `RETENTION_SWEEP_INTERVAL_MS` 周期执行，以当前时间减 `RETENTION_DAYS` 为截止点，按固定顺序分批（`RETENTION_BATCH`）删除四类**终态**运营行：`delivery_records`（仅 `succeeded`/`cancelled`/`abandoned` 且 `updated_at` 早于截止点）、`outbox_events`（仅已发布且 `published_at` 早于截止点）、`consumer_receipts`（仅 `created_at` 早于截止点）、`operation_records`（仅 `created_at` 早于截止点）。每批在独立系统事务中先选主键再带同一谓词删除，并发状态变化会使该行保留到下一轮。
- **未完成投递保护**：`pending`/`failed`/`unknown` 投递记录永不清理；只要事件仍存在上述任一可重试投递，其原始 `outbox_events` 行与 `consumer_receipts` 行都不会被清理，因此投递重试扫描（`DueEvents`）与事件级计划串行仍能读取原始信封和收据。未发布 outbox 行（`published_at IS NULL`）由 relay 重试/死信机制处理，死信 `outbox_dead_letters` 保留供调查和重驱，不参与自动清理。
- **保留期即幂等/重放窗口**：截止点之外的 `operation_records` 与 `consumer_receipts` 会被删除，之后同 `OperationID` 或同 `event_id` 的迟到重放不再被去重，可能重新执行或重复投递；需要更长幂等窗口时调大 `RETENTION_DAYS`。审计事实与哈希链保留在 `audit_logs`、`audit_chain_heads`、`audit_checkpoints`，不随运营状态清理；归档策略依赖数据库备份/PITR 与审计检查点导出，不另建归档表。清理只移除运营状态，不改变审计链。
- 清理与索引：迁移 `000042_operational_retention_indexes` 为投递状态/更新时间、消费收据创建时间、操作回执创建时间补索引，保证截止点扫描与未完成投递保护子查询不随表增长退化为全表扫描。

## 5. 配置

| 变量 | 默认 | 含义 |
|---|---|---|
| `AUDIT_CHECKPOINT_KEY` | 空（关闭签名检查点） | Base64 编码的 HMAC 密钥，只从受限配置读取 |
| `AUDIT_CHECKPOINT_FILE` | 空 | worker 关闭时导出 signed checkpoints 的 0600 文件路径 |
| `AUDIT_CHECKPOINT_TIMEOUT_MS` | 30000 | 每个租户导出检查点的独立超时预算（毫秒） |
| `WEBHOOK_ATTEMPTS` | 3 | 单次消费内 Webhook HTTP 重试次数 |
| `WEBHOOK_BACKOFF_MS` | 200 | Webhook 单次重试的退避基数 |
| `RETENTION_DAYS` | 30 | 终态运营行保留期（天），同时是操作幂等与旧消息重放窗口 |
| `RETENTION_SWEEP_INTERVAL_MS` | 3600000 | 保留清理扫描间隔（毫秒） |
| `RETENTION_BATCH` | 500 | 每张表单批删除上限 |

F1 的 outbox/relay、MQ 重试与 DLQ 配置保持不变；F2 不把这些当作外部 Webhook 或 SMTP 的投递成功证明。

## 6. 明确边界

- 通知外部系统（SMTP/短信）不保证幂等；本地 `unknown` 记录只说明结果未知，不把本地投递记录包装成绝对一次发送。
- 本批未接入真实 SMTP/短信网关、真实浏览器、真实外部 IdP、Kafka broker、MySQL 业务 profile 或最终部署；Kafka 仍是 F1 的适配器级验证。
- 检查点不是外部公证或归档服务；密钥与数据库同时失陷时不能检测重写。完整运营检查点与最终部署属 G。
