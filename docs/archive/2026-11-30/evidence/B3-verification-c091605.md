# B3：权威策略版本与事务提交验收（2026-11-30）

B3 已完成指定共同模型、提交和授权验收。接手 2fee346，分支 implementation/2026-11-30，业务提交 c091605。46 个文件 SHA-256 与 ECS 一致，3 个旧 policychange 文件按清单删除，见 [源码清单](B3-source-manifest.json) 和 [最终环境状态](B3-final-state-c091605.json)。完整 IAM、后台事件交付及后续认证协议批次尚未验收。

## 实现与边界

- db.Store.Within 将回调 context 中的 Query/Transaction 留在同一数据库事务，保留租户隔离、Store 身份和嵌套 savepoint；不会通过新 Store 或其他租户 context 逃出事务。
- platform/uow 在主库锁定目标租户权威行，同事务提交业务数据、必要策略版本、稳定随机事件 ID/outbox，以及可选 operation receipt。任一步失败全部回滚。嵌套业务写的最终实际版本也进入外层结果/收据，不用事务开始时的旧版本标注提交结果。
- RBAC 角色/权限/绑定、ABAC、目录、组织树、成员生命周期、平台 grant 和管理端共享账号持久写入接入 UoW。账号资料/凭据保留自己的 version/credential_version，使用非策略事件；成员来源收回不递增共享凭据代际。旧 post-write bumper/notifier 生产路径删除。
- 租户状态/地域/认证策略变化依据锁定的持久旧值决定是否递增 policy_version；name/domain 修改不递增。返回值直接使用事务中的实际版本，避免提交后额外回读失败产生结果歧义。
- 组织 Move 的路径重写与 parent 更新纳入一个业务 UoW。组织 Create/Move 正式 HTTP 入口接受 Idempotency-Key，按真实身份域、actor、目标租户和动作保存结果；同参数重试恢复原结果，不重复写入/递增；变参返回 409。输入规范化保留大整数，收据不能取代重试前的当前授权。
- GormSource.LoadSnapshot 用一个主库 repeatable-read 只读事务读取实际版本、角色权限、有效绑定/成员、组织路径、继承及 ABAC。每次授权/角色读取校验当前主库版本；版本不同则重载，加载期间并发变更时有界重试，失败返回 503。绑定自然到期也使旧快照失效。
- RBAC、ABAC、角色列表及 RPC policy_version 来自同一个决策快照，不混合不同视图，也不把租户准入较早读取的版本贴到较新授权数据上。
- 事件包含真实 actor、身份域、目标租户、动作、受影响 ID、版本、提交结果与时间。admin 的这些写入不再同步连接 broker。**worker relay、publisher confirms、广播队列、重试/DLQ、审计消费者与通知/Webhook 交付仍在 F1/F2**，本批没有声明事件已发布或审计已落库。

operation_records 是后续业务/认证状态机的共同接口；本批验收并发、失败回滚、结果回取、意图冲突及正式组织入口。**所有建号/分配端点、改密/MFA/下线请求的完整幂等编排，以及 Redis/DB 间签发恢复，继续在 C2/C3/E1 接线验收**，不能以这个接口测试替代完整链路。

## 两库迁移与恢复

新增 000018_transactional_policy，创建 outbox_events 与 operation_records，包含 pending/available/lease、发布状态及租户索引。Down 拒绝删除持久安全事实，回退使用备份。

| 数据库 | 已核对状态 |
|---|---|
| PostgreSQL iam / iam_verify / iam_b3_migration | 各 17 条迁移 |
| PostgreSQL iam_b3_backup_restore | 恢复 B2 iam_verify 备份，16 条迁移 |
| MySQL iam_b3_migration | 18 条迁移，独立 B3 验证库 |
| MySQL iam 业务 profile | 未接入 auth/admin 运行配置，不声明正式进程验收 |

两库完成 B2→B3 升级、既有租户保留、晚期 DDL 碰撞失败、恢复后升级、重复跳过及空库初始化。PG 的 DDL 故障同事务回滚；MySQL 的部分 DDL 不写迁移版本，恢复夹具备份后升级通过。PG 缺 000013 的历史编号保持不变。

/opt/iam-dev/backups/B3-20261130/ 保存 iam/iam_verify dump、原 runtime.env、B2 三个二进制，以及覆盖前和最终源码快照。独立数据库恢复已验证。凭据未打印/上传，runtime 配置未修改；生产测试的端口和 3600 秒 TTL/对账周期只通过进程环境覆盖。

## 指定验证与证据

远端日志根：/opt/iam-dev/logs/implementation/B3-20261130/。指定用例无跳过；本机未配置数据库时的既有默认跳过不计为真库通过。

| 验证 | 实际结果 / 日志 |
|---|---|
| 本机 make test、受影响 go vet、diff --check | 通过；local-make-test.log，退出码均 0 |
| 两库升级、失败恢复、重复、空库 | 通过；postgres/mysql-migrations.log、migrations/ |
| 数据/版本/outbox/receipt 四处失败 | 两库真实事务完整回滚；*-uow-accepted-1/2.log |
| 8 个并发同次请求、原结果恢复、变参/身份域隔离、嵌套最终版本 | 两库通过，无重复凭据代际/事件；同上 |
| 实际仓储不能缺事件、凭据/租户回滚、复合 Move 回滚/恢复、软删除与字段归属 | 两库通过；*-repository-accepted-1/2.log |
| 两独立快照，成员暂停/恢复/移出、角色权限缩减、其他来源保留 | 两库通过；*-policysnapshot-accepted-1/2.log |
| 主库版本/新策略加载故障，缓存新鲜仍 503 | 两库通过；同上 |
| 加载中并发提交，数据与版本同视图；缓存授权自然到期 | 两库通过；同上 |
| B1/B2 受影响模型回归 | 每驱动每次共 15 个顶层用例（10 个 B3、5 个 B1/B2），两次通过无跳过 |
| A1/A2 六组指定回归 | 通过无跳过；A1-regression.log、A2-*-regression.log |
| auth/admin/worker 正式二进制 | build-delivery.log 退出码 0；final-state.json 保存 SHA-256 |
| 两正式 auth + 正式 admin | 两次通过；production-verified-first/second.log、auth-1/2.log、admin.log |

可重复命令（迁移脚本只重建本批独立验证库；model 脚本先在受限 toolchain/runtime shell 执行）：

~~~sh
bash scripts/verify-b3-migrations.sh postgres /opt/iam-dev/logs/implementation/B3-20261130/migrations
bash scripts/verify-b3-migrations.sh mysql /opt/iam-dev/logs/implementation/B3-20261130/migrations
python3 scripts/verify-b3-models.py postgres /opt/iam-dev/logs/implementation/B3-20261130 accepted-1
python3 scripts/verify-b3-models.py mysql /opt/iam-dev/logs/implementation/B3-20261130 accepted-1
# 同样执行 accepted-2
/opt/iam-dev/bin/iam-dev build
bash scripts/verify-b3-production.sh
~~~

正式测试使用 auth HTTP 8080/8082、gRPC 18090/18091、admin HTTP 8081；两个 auth TTL 与对账周期均 3600 秒，worker/relay 停止。平台主体通过正式 admin HTTP 创建普通角色/权限/绑定，逐副本预热后撤销权限、恢复、撤销绑定。两个副本立即拒绝旧权限，RPC 版本与当前持久状态一致；所有测试 outbox 均未发布，证明收回不依赖消息、TTL 或对账。另验正式 HTTP 组织 Create 重试原结果/同版本及真实 actor/身份域/目标事实。

签名测试凭据使用正式密钥和当前 credential_version，只验证本批进程及授权/写入路径，**没有冒充平台 MFA 登录、标准 RP、真实浏览器或完整 IAM 验收**。

## 失败记录与结束状态

- 首轮 PG 子树重写发现 CONCAT 参数类型不明确，增加 PG text cast、MySQL 使用对应 substring 语法，两库复合 Move 回滚/重试通过。
- 平台事务重检因创建另一 db.Store 触发事务身份冲突，改为复用当前 Store/事务；B2 生命周期两库回归通过。
- 首版正式验证脚本调用远端不存在的 rg，条件语句未传播工具失败；改用 Python 强制检查真正执行/无跳过。首轮 production-first/second.log 保留，最终 verified-first/second 复验通过。
- 同步检查曾把本 session 已提前同步的 A1 回归文件误判为新文件漂移；文件与最终候选摘要相同，已保存最终快照并逐项重新校验，未发现远端独立业务修改。
- 旧轮平台测试的无所属租户 outbox 夹具按 p_b1_ 前缀清理，后续平台测试自行清理事件/收据。final-state.json 核对测试租户、outbox、operation 无夹具残留。
- auth 两副本/admin 正常 TERM 停止，process-exits.log 退出码全部 0；worker 未运行；四项基础容器 healthy，无故障开关。受控平台 root/原配置保留。

下一批 C1：读取专题 04，先补独立 RP、标准顶层响应、client/用途/audience/PKCE/回调与 nonce/state 的实际入口验证。F1 后续从本批未发布 outbox 的 worker relay/交付开始，不把 B3 即时权威判定当作事件交付完成。
