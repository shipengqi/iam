# F1：持久事件交付与审计接线契约

本文件记录 F1 批次的服务端契约与边界。规则来源：[ADR-0011](../adr/0011-transactional-events-and-authoritative-policy.md)。真实验收已于 2026-12-01 完成。

## 1. 事件事实的提交

- `uow.Store.Execute` 在一个主库事务中提交业务数据、权威 `policy_version`、outbox 事件与可选操作收据。业务服务不直接依赖 broker 成功。租户权威行锁仅在策略变更（含 `ExecuteWhen`）、`OperationID` 回执或显式 `Serialize` 事务中获取；普通审计写只读租户行，但版本与 outbox 仍在同一事务提交。
- `outbox.Writer.Publish` 为不经过 UoW 的认证事实（登录成功/失败）提供同样的持久入口：事件 ID、租户、主题、信封与 occurred_at 必须在写库前确定；缺任一项返回错误，不生成半条事件。
- 所有持久生产者（UoW、outbox、审计与通知直发）的身份由 `mq.NewEvent` 统一收口：显式 ID 原样保留、时间统一 UTC、必填字段校验；传输适配器不再生成 `evt_%d` 计数器 ID。ADR-0011 允许至少一次交付，因此直发事件也携带稳定 ID：同一事实的重试与 Flush 必须复用原 ID，不能重建信封；`notify.Notification.ID` 与 `notify.AuditEvent.ID` 缺失时直发路径返回错误。消费者按 `event_id` 去重、按内容哈希识别冲突，不能再假设只有 broker 重投才会产生重复。
- 登录入口 `/api/v1/auth/login` 与 `/api/v1/sso/login` 都在认证判定后、凭据交付前写入 `audit.logged`。actor 只取权威主体，失败事件 actor 为空且 `identifier` 仅作为尝试目标写入 details；密码不进入事件。审计写入失败返回 503，不把未落事实的登录报告为成功。
- `domain.changed` 是 UoW 写入 audit 主题的事实，载荷含 action、actor_id、identity_tenant_id、operation_id、outcome、affected 与 version。worker 将其投影为审计行；租户和 actor 均来自事务上下文，不来自客户端请求头。

## 2. relay 的抢占、确认与重试

- `outbox.Relay.ProcessOnce` 使用 `SELECT ... FOR UPDATE SKIP LOCKED` 领取待发布行，同事务写入 lease_owner / lease_until 并递增 attempts；多个 relay/进程不会重复领取同一行。
- 发布使用 `mq.Queue.Publish`。RabbitMQ 适配器启用 publisher confirm 与 mandatory：broker nack、return 或确认超时都视为发布失败；成功收到 ack 才能标记 `published_at`。确认后的进程崩溃允许重复发布，由消费侧幂等吸收。
- 临时失败把行退回待发状态并按 `attempts` 计算指数退避；耗尽 `RELAY_MAX_ATTEMPTS` 后写入 `outbox_dead_letters` 并删除待发行。死信保留原信封、尝试次数和失败原因，可调查/重驱，不静默丢弃。
- 无效信封直接死信，不参与业务重试。relay 的统计接口分别报告 pending / published / dead，供 operability 与验收查询。
- 已发布 outbox 行在保留期后由 worker 分批清理，但仅当该事件没有待重试的投递记录时才删除；未发布行与死信不由保留清理删除。清理范围、未完成投递保护与保留期语义见 [F2 §4](F2-DELIVERY-RECEIPT-CONTRACT.md#4-运营状态保留与清理)。

## 3. 工作队列、提示队列与失败处置

- RabbitMQ 生产者在发布时声明 `iam.events`、`iam.dlx` 与 `iam:dead`，不依赖消费者先行创建 exchange（M09）。
- 工作队列 `iam:<topic>:<group>` 为持久队列。消费失败按 `MQ_RETRY_DELAYS_MS` 定义的退避阶梯由适配器显式投递到 `iam:<topic>:retry:<n>`；该重试队列带 DLX，TTL 到期后回到原主题。无效消息或重试耗尽由适配器显式投递到 `iam:dead`。只有重试队列或死信副本被 broker 接受后才 ACK 原投递；两种写入都失败时原投递按 requeue 退回 broker，宁可重复也不静默丢弃（N06）。消费者通道设置 `basic.qos` 预取上限（`MQ_PREFETCH_COUNT`，默认 20），通道被 broker 关闭时按有界退避重开通道并重绑同一队列，订阅不会静默停摆。工作队列本身不依赖不可原地修改的 broker DLX 参数，因而兼容旧队列。DLQ 失败处置、预取与重连由适配器级测试覆盖；`RABBITMQ_URL` 未设置时不冒充真实 broker 验收。
- Kafka 适配器在单个 partition 内停止拉取下一条，直到当前消息成功或隔离到 `<topic>.dlq` 后才提交当前 offset；后一条消息的成功不会越过前一条失败消息提交（N07）。死信写入失败时按退避重试，副本被接受前不推进 offset。当前环境没有 Kafka 服务器，验证由注入 writer/reader 的适配器级测试完成，不冒充真实 Kafka 部署验收。
- auth 实例的策略失效提示使用 `SubscribeHint`：RabbitMQ 下每个在线实例拥有独立 exclusive/auto-delete 队列 `iam:policy:hint:<instance>`，直接绑定到 `policy` 路由键；其他驱动退化为普通订阅。提示丢失不改变权威判定，下一次主库版本检查仍会重载。

## 4. 审计落库与边界

- worker 的 `Dispatcher` 处理 `audit.logged` 与 `domain.changed`，审计行按 event_id 幂等；`audit_logs.metadata` 保存 outcome / occurred_at 及领域细节，`target` 保存资源/受影响目标，`hash` 保存规范序列化链节点。
- 本批只接线生产与交付，不关闭 N08 的并发链头竞态、消费收据同事务、通知/Webhook 独立投递记录与可信检查点：这些属于 F2。哈希链只证明给定链头下的记录一致性，不宣称防止具数据库写权限者重写历史。

## 5. 配置

| 变量 | 默认 | 含义 |
|---|---|---|
| `MQ_DRIVER` | memory | rabbitmq 时启用 confirm/DLX/重试拓扑 |
| `MQ_RETRY_DELAYS_MS` | 1000,5000,30000,120000,600000 | RabbitMQ 重试队列 TTL / Kafka 退避阶梯 |
| `MQ_PREFETCH_COUNT` | 20 | RabbitMQ 消费者通道 `basic.qos` 预取上限 |
| `MQ_PUBLISH_CONFIRM_TIMEOUT` | 代码内 5s | 生产确认等待上限（通过代码配置） |
| `WORKER_RELAY_OWNER` | 随机 | relay 抢占租约 owner |
| `RELAY_POLL_MS` | 200 | 轮询间隔 |
| `RELAY_BATCH` | 32 | 每次抢占上限 |
| `RELAY_MAX_ATTEMPTS` | 5 | 发布尝试耗尽后转死信 |
| `AUTH_INSTANCE_ID` | 随机 | 每实例策略提示队列标识 |

凭据只在远端受限配置中存在；本文件不记录口令或连接串。
