# 05：审计、MQ 与策略一致性

范围：P2-01 的审计生产者接线、P2-02 的领域/版本/消息提交；新增 N06～N08。ECS 的 RabbitMQ 基础发布/消费测试已通过，broker 故障、多副本及完整业务事件链路仍为 E2/V，见[环境记录](../../REMOTE-DEV-ENV.md)。权限收回已确认采用 [ADR-0004](../../adr/0004-authoritative-permission-revocation.md) 的即时权威判断。


**2026-11-30 B3 更新**：P2-02 的指定提交/读取问题已完成两库及正式双 auth 验收，见 [B3 证据](evidence/B3-verification-c091605.md)。业务 UoW 同事务记录数据、权威版本、outbox/可选操作收据；一致主库视图与每次判定版本校验使未交付消息不延长收回。M10 的双正式副本、M11 的指定事务/状态故障、M12 的并发一致视图通过。以下源码位置是原审查基线证据，旧 policychange 分离提交路径已删除。

**2026-12-01 F2 更新**：消费收据同事务、N08 并发审计链、通知/Webhook 独立投递与可导出的签名检查点已完成指定验收，见 [F2 证据](evidence/F2-verification.md) 与 [F2 契约](../../contracts/F2-DELIVERY-RECEIPT-CONTRACT.md)。M07（并发不同/重复事件线性且幂等）、M08（成功 Webhook 不因另一目标失败重发）、M13（重复信封不重复落审计，冲突 ID 隔离）、M15 的链重验与签名检查点边界通过；外部 SMTP/第三方接收端、Kafka broker、外部归档与 M14 的完整运营检查点仍属 G，其余 M 用例不因此完成。

**2026-12-01 F1 更新**：relay/confirms、审计生产接线、工作/提示队列与有界退避/DLQ 已完成指定验收，见 [F1 证据](evidence/F1-verification.md) 与 [F1 契约](../../contracts/F1-EVENT-DELIVERY-CONTRACT.md)。M01（真实登录→审计）、M02（broker 停机/恢复）、M03（两 auth 副本各自收到提示）、M04/N06（退避与死信）、M05/N07（Kafka adapter 级不越 offset）、M09（纯生产者拓扑）通过；M13 的重复交付幂等仅验证审计 event_id 唯一性。

## 1. 消费端存在，业务生产端尚未闭环

证据：packages/go/notify/audit.go:35、40；apps/worker/internal/consumer/dispatcher.go:28；auth/admin 的 main 装配。

Auditor、AuditSink、通知和 Webhook 消费实现均已存在；生产认证/管理链路没有完成 Auditor.Record 接线。历史隔离环境中，多次登录和管理操作后 audit_logs 为 0。构造并测试消费者不能证明业务事件正在产生。

建议为登录成功/失败、用户和角色变更、租户状态变更、凭据撤销建立事件契约：真实 actor、可信 tenant、目标、动作、结果、时间、稳定事件 ID。明确事务前失败、事务回滚、事务提交后的事件区别，不把客户端自报身份作为审计主体。

审计读取、真实活动列表、Webhook 订阅和通知投递也要关联到同一批实际事件；页面上的 demo 数据不能作为产出证据。

## 2. 领域变更、版本和广播不是同一次提交

证据：apps/admin-apiserver/internal/service/rbac_admin_service.go:38、83；cmd/admin-apiserver/main.go:147；internal/policychange/change.go:44。

当前先完成角色等领域写入，再 bump version，再 Publish。bump 失败在 notifier 中只记录日志；发布失败也只 warn。中途进程退出或网络失败，会留下数据已变但版本/消息不完整的状态。

建议一次数据库事务提交领域数据、版本和 outbox；可靠发布使用稳定事件 ID；成功与失败的界面/HTTP 语义与已提交状态一致。版本不应是单独的“通知动作”，而是变化提交的一部分。

TTL 是恢复机制，不是原子性保障。即时收回规则已确认：收回成功返回后的新授权判定必须使用权威状态，对账源、当前版本或新策略无法确认时返回 503，不继续用旧的允许结果。授权侧不能仅依赖 outbox 最终发布、MQ 秒级传播或 TTL 来满足此规则。

## 3. 广播与消费者组的语义不一致

证据：apps/auth-service/cmd/auth-service/main.go:268；packages/go/platform/mq/rabbitmq.go:75；kafka.go:49、75。

auth 默认 group=iam-auth。RabbitMQ 为 topic+group 建队列，多个同 group 实例竞争同一队列；Kafka 使用 GroupID，也是在同组分配消息。各 auth 副本各有本地快照，因此某一个副本收到变化不等于其他副本已经失效。

建议区分两种消费用途：worker 是任务分摊，可共享 group；策略副本失效需要各自获知变化，不能复用任务分摊语义。可选 per-instance 订阅、独立广播机制或以共享版本读取作为强制条件；同时设计副本退出后的队列/group 清理，避免只靠随机实例 ID 形成无限积累。

验收必须直接请求每个 auth 实例，不能只通过负载均衡采样一次。还须检查断线重连、重启后补偿和事件顺序；所有副本的本地缓存版本都应有可观察证据。

## 4. RabbitMQ 暂时失败被不重入队 NACK（N06）

证据：packages/go/platform/mq/rabbitmq.go:97、112；apps/worker/internal/consumer/dispatcher.go:27。

Dispatcher 返回错误并注释由 MQ 重试；Rabbit adapter 却调用 Nack(tag,false,false)。应用的 QueueDeclare args 没有定义 DLX/重试拓扑。若 broker 没有另配死信策略，失败消息会被丢弃；即便存在 DLQ，也不是自动完成原业务重试。

建议区分可重试的 DB/网络故障、永久无效消息与业务拒绝。可重试失败使用有界退避，耗尽进入可观察 DLQ；处理过程保持幂等，不无限立即 requeue。DLQ 的检查和重新驱动路径是功能的一部分。

另外，Publish 使用 iam.events exchange，声明却只在 Subscribe。新环境的纯生产者依赖其他实例先订阅建立 exchange，生产生命周期不自足。建议生产者初始化时保证必需拓扑，不将“交换机恰好已有”当成前置条件。

## 5. Kafka 跳过失败消息后可能提交其后的 offset（N07）

证据：packages/go/platform/mq/kafka.go:92、113、116；当前依赖 kafka-go v0.4.51 的 reader.go:807、866。

handler 失败后 continue，接着 FetchMessage 读取下一条，而不是重新处理当前消息。库说明同一 partition 的 CommitMessages 提交最高 offset 会覆盖前面的消息。如果 A 失败、B 成功并提交 B，A 的 offset 也被越过；注释中的“不提交，等待重投”不能保证 A 自动回来。

建议在每个 partition 内保证失败消息处理/处置完毕后才推进提交，或可靠记录待重试任务后有控制地提交。临时失败、毒消息转 DLQ、重试耗尽分别明确，不能只删掉 CommitMessages 调用便声称至少一次。

broker 重启和 consumer rebalance 也要验证。业务副作用完成、提交 offset 失败时可能重复消费，消费者必须幂等。

## 6. 审计哈希链与幂等存在并发竞态（N08）

证据：apps/worker/internal/consumer/audit.go:55、66、96；migrations/*/000002_audit_event_id.up.sql。

两个不同事件同时读取同一个最后 hash，各自基于相同前序生成 hash 后插入，会形成两个分支；按 id 顺序重验时，后一行并非以前一行 hash 为前序。单次 Hash 函数确定性测试不能证明并发链正确。

相同事件重复消费也可能同时通过 Count 预检查，数据库唯一约束会让其中一个 Create 报冲突。正确幂等语义需要识别“同一事件已成功提交”，并处理重复 ID 但不同内容的异常，而不是一概无限重试。

建议在同一租户的链头更新与审计插入之间建立事务/串行化规则，并定义序号和重验方法。事件 ID 对真实事件必须稳定且足够唯一；MQ 默认 evt_进程内计数不适合作为跨进程统一幂等键。Auditor 的 payload ID 与 envelope ID 也要有明确分工。

审计已落库、Webhook 部分投递失败时，整条消息可能重试。建议为每个订阅目标保存独立投递结果/幂等键，避免成功目标被重复调用；接收端的去重契约需显式约定。

## 7. 事件可靠性需要覆盖全程

| 阶段 | 需要的约束 |
|---|---|
| 业务提交 | 数据、版本、outbox 一致 |
| 发布 | 稳定事件 ID，明确 broker 接收确认及失败重试 |
| 消费 | 临时故障不丢，毒消息有隔离，成功后才适当确认 |
| 副作用 | 审计/通知/Webhook 各自幂等或明确重复语义 |
| 策略失效 | 所有独立快照副本获知，版本能对账 |
| 运营 | 待发数量、重试、DLQ、缓存版本、消费滞后可观察 |

不必为每个环节增加独立微服务；需要的是清楚的提交和交付 interface，以及状态的唯一归属。

## 8. 已选定的提交与交付方案

详见 [ADR-0011](../../adr/0011-transactional-events-and-authoritative-policy.md)。以下由用户授权按常见做法选定，均待实现验证。

### 8.1 主库权威状态与同事务 outbox

初期以数据库主库作为账号、策略和授权版本的共享权威源，认证/授权入口读取当前版本；不从滞后只读副本或 MQ 消息推断仍有权限。版本与快照数据在同一一致数据库视图读取，快照标注实际版本，当前版本变化后重载；无法确认则 503。成员来源状态、目录及角色变化同事务递增相应版本，避免版本新、数据旧的混合快照。

业务服务的一个 Unit of Work 提交数据、版本、必要审计事实及 outbox。outbox 位于相同数据库，worker 的 relay 负责抢占、租约、发布与确认；DB 可写时 broker 短暂不可用不阻断已持久动作。publisher confirm/mandatory 返回按消息用途处理，确认接收不等于消费者完成；消息在正确的持久任务路由可交付前不能标成完成。

outbox 使用稳定全局事件 ID、来源及目标，确认后标记已发布；确认成功后进程崩溃可重复发布，通过幂等消费恢复。消费收据与数据库副作用同事务，相同 ID 相同内容视为已处理，相同 ID 不同内容隔离调查，不无限重试或静默覆盖。

登录/恢复涉及 Redis 和 DB，分别记录 authentication_verified、credential_issuance_pending/issued/failed 等真实阶段及稳定 operation_id，持久化关键意图和恢复结果，不把密码验证成功当成已签发登录。缺失关键持久记录不能默默继续；不声称跨存储有单数据库事务。

### 8.2 任务队列与缓存广播分开

RabbitMQ 作为第一验收驱动。审计/通知任务使用持久工作队列，多个 worker 共享 group；在线 auth 实例的失效提示使用每实例自己的临时 exclusive/auto-delete 队列。原 topic 驱动不满足此区别时调整订阅接口，不能把随机 group 永久保留。提示丢失/重连靠主库版本和重新加载恢复，不延长已收回权限。

发布者初始化所需 exchange 和任务路由，消费者按用途初始化队列；部署前固定 broker 版本及消息 schema。生产需要 HA 时选合适持久复制队列，单节点开发仅验证交付逻辑，不宣称具备集群高可用。

暂时消费失败初期采用有界指数退避（例如 1/5/30/120/600 秒），耗尽转 DLQ并保留事件及失败原因；无效 schema/永久拒绝可直接隔离。成功后确认，不能使用无补偿 NACK 丢弃。Kafka 按 partition 完成或可靠记录失败处置后才前移 offset；不通过 RabbitMQ 通过推导 Kafka 也通过。

### 8.3 审计链、投递和故障结果

审计按身份域/租户流维护 chain_head、单调序号和规范序列化版本。锁定链头、插入日志和更新链头同事务；平台主体与目标租户分别记录，未经认证的失败尝试不能伪记为目标用户本人操作。普通查询按审计动作权限及目标组织/租户范围过滤，秘密凭据不进入 payload。

哈希链只证明在给定可信链头下的记录一致性。正式宣称检测数据库管理员重写历史时，需要独立保护的签名检查点/外部归档；开发验收先验证线性链、重复事件和可导出检查点，明确保证边界。

审计落库与通知/Webhook 投递分别保存状态，采用 event_id+target 的幂等键和独立重试。Webhook 使用签名、受控超时及目标策略，已成功订阅不因另一订阅失败重做。SMTP 等外部系统不保证幂等时，记录未知结果及可能重复，不能声称绝对一次发送。

## 9. 远端验收

| 用例 | 动作 | 预期 |
|---|---|---|
| M01 | 真实登录/角色变化 → worker → 审计查询 | 有真实可关联事件，actor/目标正确 |
| M02 | DB 已提交但发布不可用，再恢复 | outbox 最终发布，不丢事件 |
| M03 | 两个 auth 副本，授予/撤销角色 | 每个副本分别验证新判定 |
| M10 | 收回角色成功后故意丢失或延迟广播，逐一请求每个 auth 副本 | 权威判定拒绝已收回权限，旧快照不放行 |
| M11 | 数据提交、版本写入或新策略加载处注入失败 | 提交结果与数据/版本一致；无法确认新状态时 503，不沿用旧允许结果 |
| M04 | Rabbit handler 第一次临时失败，随后成功 | 有界重试成功，不静默 NACK 丢弃 |
| M05 | Kafka 同 partition A 失败、B 成功 | A 未处理/可靠处置前不会被 B 的提交跳过 |
| M06 | consumer rebalance、broker/worker 重启 | 已提交业务可恢复，重复消费不重复落库 |
| M07 | 同租户并发不同审计事件、并发重复同一事件 | 线性 hash 链正确，去重结果一致 |
| M08 | Webhook 部分成功、部分失败 | 成功目标不无控制重复，失败目标可追踪恢复 |
| M09 | 新 broker 拓扑、只有生产者启动 | 必需 exchange/topic 初始化正确 |
| M12 | 快照读取期间并发变更版本与角色/成员数据 | 快照与标注版本来自一致视图，不把旧数据贴新版本 |
| M13 | broker 接收确认后 relay 崩溃、消费者副作用提交后确认失败 | 重复交付被幂等处理，不重复审计；未知外部交付状态明确 |
| M14 | auth 实例断连、退出和重建 | 临时队列清理，权威版本保持正确，不积累永久随机 group |
| M15 | 修改历史日志及重算数据库内链头 | 检查点保证边界清楚，有外部可信检查点时检测改写，不误称仅哈希即可防所有篡改 |

outbox、relay 归属、广播及审计串行范围已选定，具体数据结构与故障行为仍待实现验收；broker 连通不代表上述链路完成。
