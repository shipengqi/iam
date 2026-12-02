# 07：远端分批实施计划与验收门禁

> **状态：已完成归档，只读历史。** 2026-12-02 移入 `docs/archive/2026-11-30/`。计划中的 A1～G 全部批次已于 2026-12-01 验收完毕，本表不再是待办清单；下文“仍按边界保留”的项目需新建独立验收记录。当前索引见 [docs 索引](../../README.md)。

日期：2026-11-30。审查源码基线：3a67f5d。用户已授权后续规则依据常见做法由审查者确定；A1/P0-01 与 A2/P1-03、P1-08、N11 已完成指定验收（[A1 证据](evidence/A1-verification-7e7b41c.md)、[A2 证据](evidence/A2-verification-6f0defd.md)），B1 持久模型已完成指定验收（[B1 证据](evidence/B1-verification-f27860e.md)），B2 已完成指定模型与正式进程验收（[B2 证据](evidence/B2-verification-13d257a.md)），B3 已完成指定事务与权威快照验收（[B3 证据](evidence/B3-verification-c091605.md)），C1 已完成指定协议批次验收（[C1 证据](evidence/C1-verification.md)），C2 已完成指定认证上下文/受限 MFA/非 SSO 事务验收（[C2 证据](evidence/C2-verification.md)），C3 已完成指定撤销范围/持久代际/刷新提交与回取验收（[C3 证据](evidence/C3-verification.md)），C4 已完成指定明确外部身份绑定验收（[C4 证据](evidence/C4-verification.md)），D1 已完成指定成员数据范围与字段投影验收（[D1 证据](evidence/D1-verification.md)），D2 已完成指定委派与建号分配验收（[D2 证据](evidence/D2-verification.md)），E1 已完成指定管理提交/运行时客户端登记验收（[E1 证据](evidence/E1-verification.md)），E2 已完成指定登出与 Back-Channel 验收（[E2 证据](evidence/E2-verification.md)），F1 已完成指定可靠交付与审计接线验收（[F1 证据](evidence/F1-verification.md)），F2 已完成指定消费收据/审计链/独立投递验收（[F2 证据](evidence/F2-verification.md)），G 已完成外部 HTTPS profile/真实浏览器/正式进程矩阵的指定验收（[G 证据](evidence/G-verification.md)、[契约](../../contracts/G-DEPLOYMENT-CONTRACT.md)）；公网域名/CA、K8s 集群、mTLS、真实外部提供方与 Kafka/MySQL 业务 profile 仍按边界保留。此计划可直接用于远端逐批开发和验证，不再逐条等待默认规则确认。

## 1. 当前可用状态

- ECS：47.114.47.216，工作区 /opt/iam-dev/repo，入口 /opt/iam-dev/bin/iam-dev。
- PostgreSQL、Redis、RabbitMQ 基础检查已通过；Go/前端构建和部分原有基础设施测试通过。
- 审查基线 auth 曾复现 `policy snapshot warmup failed` / `db: tenant context missing`，退出码 1；A1 已修复，B1 正式二进制启动及基础 HTTP/gRPC 通过。完整登录和管理链路仍未验收。
- 远端是源码快照，没有 Git 历史；本机实施分支为源码真相源，逐批核对摘要后同步。配置、生成凭据和数据卷留在 /opt/iam-dev/config 等独立目录。
- 审查基线为 14 份 PostgreSQL / 15 份 MySQL；B1 后 iam/iam_verify 各 15 条 PG 迁移，MySQL 验证库 16 条。后续模型另加迁移，不能因 PG 原缺 000013 补造文件。

环境命令及真实日志见 [REMOTE-DEV-ENV](../../REMOTE-DEV-ENV.md)。本机连接：

~~~sh
ssh -F /Users/C5406922/.ssh/iam_ecs_dev.conf -o BatchMode=yes iam-dev-ecs
~~~

## 2. 阅读顺序与实施依赖

01～06 是问题归属和阅读顺序；实现按下图依赖。每个阶段拆成小提交，记录其通过范围，不把模块测试当作尚未完成的真实入口通过。

~~~mermaid
flowchart TD
  A[01 原始启动与准入] --> B[02/03/05 共同持久模型]
  B --> C[03/04 标准协议与真实认证]
  B --> D[02 数据范围与平台授权]
  C --> D
  C --> E[04 管理 UI 与运行时接入]
  D --> E
  B --> F[05 交付重试与审计链]
  E --> G[06 独立进程与部署验收]
  F --> G
~~~

业务修复不使用临时 overlay 绕过前置缺陷。诊断夹具、虚拟认证器及模拟 IdP 可验证对应模块，明确标注模拟范围；最终验收使用实际正式入口。

## 3. 分批实施

| 批次 | 具体工作 | 覆盖问题与文档 | 该批最低验收 |
|---|---|---|---|
| A1 | 在唯一可信编排点绑定身份域/租户 context，修启动、冷加载、重载和 MQ 回调，已有不同租户拒绝 | 01 / P0-01 | 有真实种子原始二进制启动；普通角色冷加载及过期重载通过，租户不匹配拒绝 |
| A2（已验收） | 生命周期准入、状态错误映射、限流在路由前装配、监听与拨号语义分开 | 01 / P1-03、P1-08、N11；06 | 不存在/停用/删除域不能正常认证；后端不可用 503，超限 429；平台治理目标租户的独立身份域校验留待 B2/D2。详见 [A2 证据](evidence/A2-verification-6f0defd.md) |
| B1（已验收） | 账号状态与 credential_version、认证器/恢复批次、成员生命周期/ID、主组织关联迁移 | ADR-0001、0005、0009；[B1 证据](evidence/B1-verification-f27860e.md) | 数据与版本同提交；旧凭据重新认证；移出再加入不复活旧绑定；PG/MySQL 分别演练并验证。共同 UoW 已在 B3 验收；完整保证/受限恢复/撤销范围及签发恢复仍在 C2/C3/E1 |
| B2（已验收指定边界） | 普通角色作用域类型、目录、绑定来源、独立平台域/账号/授权及资源范围模型 | ADR-0002、0003；02 / P0-02、P0-05、N13/N15 | 共享组织角色不等于租户级权限；孤立绑定不自动升级；平台种子受控，普通同名角色无平台能力；[B2 证据](evidence/B2-verification-13d257a.md)，完整 D1/D2/C2 仍待实施 |
| B3（已验收指定边界） | 主库权威版本、业务 Unit of Work、outbox、幂等操作记录和一致快照读取 | ADR-0004、0011；05 / P2-02；[B3 证据](evidence/B3-verification-c091605.md) | 两库同事务/失败回滚/一致视图通过；两正式 auth 副本在事件未交付时立即收回；relay/审计及后续端点幂等仍 F1/F2/C2/C3/E1 |
| C1（已验收指定边界） | 标准 Discovery/Token/Userinfo、public/confidential 客户端约束、PKCE、用途/audience、nonce/state | 04 / P1-01、P1-02、N09/N10 | 独立 public/confidential RP 与正式进程两次通过；ID/错误 audience/client/PKCE/回调拒绝，当前登记缩减生效；[C1 证据](evidence/C1-verification.md)。完整认证保证/刷新提交/登出仍 C2/C3/E2 |
| C2（已验收指定边界） | 统一真实认证上下文、非 SSO 事务、MFA 首登/因子选择/受限恢复、当前策略与时间判断 | ADR-0008、0009；03 / P1-06、P1-07、N04/N12/N17/N18/N19；[C2 证据](evidence/C2-verification.md) | 真库/真 Redis 下首登受限绑定、恢复码受限重绑、策略升级后旧密码会话拒绝、非 SSO 事务换码两次通过；Token 带 amr/auth_time。资源端强制检查、刷新时间保持、SDK/UI 消费属 D/C3/E1 |
| C3（已验收指定边界） | 贯穿原认证代际、会话/family/Token 明确撤销和条件轮换/30 秒回取 | ADR-0005、0006、0007；03 / N01/N02/N03/N05/N16、P1-09；[C3 证据](evidence/C3-verification.md) | 真实 PG/Redis 两次通过：改密/全局下线后旧 code/refresh 不复活、默认退出只影响来源会话、`request_id` 同次回取并发/过期有明确语义；SDK 接线、Back-Channel 与完整 UI 仍属 E/G |
| C4（已验收指定边界） | 稳定来源命名空间 + subject 绑定，关闭默认邮箱合并/JIT，双向确认、受控预置与解绑 | ADR-0010；03 / P0-04；[C4 证据](evidence/C4-verification.md) | 真库/真 Redis 两次通过：已验证/未验证邮箱不合并、换 issuer 不继承、JIT 显式开启且无组织/角色、停用账号不恢复、绑定与解绑有生命周期门禁；[服务端契约](../../contracts/C4-FEDERATED-BINDING-CONTRACT.md)。真实 IdP、保证映射与 UI/SDK 仍属 D/E/G |
| D1（已验收指定边界） | 权威成员数据范围、列表/总数/导出同范围、显式字段投影、可信目标与事务内复核 | 02 / P0-02、P0-03、N13/N14/N15；[D1 证据](evidence/D1-verification.md) | 真库两次通过：A 精确/继承/B/无组织、暂停成员、范围外 404、假头不扩权、联系方式完整而安全字段不返回、成员状态事务复核；D2 委派与正式 token 管理矩阵未开始 |
| D2（已验收指定边界） | 目录发布、grant/revoke 编排、角色定义/继承约束、成员分配与共享身份权限分开 | ADR-0001～0004；02；[D2 证据](evidence/D2-verification.md) | 真库两次通过：A 来源不能发布/授予 B；精确目录不能继承；本人授予同校验；HR 可建号分配且保留其他关系；组织管理员不能建号或全量替换；[服务端契约](../../contracts/D2-DELEGATION-PROVISIONING-CONTRACT.md)。完整 HTTP token 矩阵、组织内职务修改与 UI 仍待 E/G |
| E1（已验收指定边界） | 用户事务与状态映射、真实客户端 CRUD/激活、前端/SDK 契约一致 | 04 / P1-04、P1-05、P1-10、P2-01；[E1 证据](evidence/E1-verification.md) | PG/MySQL 各两次通过：单标识连续创建、整体回滚、操作收据回取/冲突、UI↔后端状态映射；正式 auth 二进制上由新注册 public/confidential 客户端完成 PKCE/code/userinfo，停用后再次登录拒绝；[服务端契约](../../contracts/E1-ADMIN-CLIENT-CONTRACT.md)。真实浏览器、自助联邦绑定 UI、完整管理 token 矩阵仍属 E2/G |
| E2（已验收指定边界） | RP-Initiated 修复、Back-Channel 登记/签名/重试、实际 RP 会话关闭 | 04 / N20；ADR-0006；[E2 证据](evidence/E2-verification.md) | 精确登出回调/client-hint/state，通知重复幂等，实际关联会话失效；PG/MySQL 与真实 Redis 各两次通过，正式 auth 上两独立会话只见来源会话失效，登记 RP 收到验签重试且 jti 稳定；[服务端契约](../../contracts/E2-LOGOUT-BACKCHANNEL-CONTRACT.md)。真实浏览器/外部 IdP 与完整部署仍属 G |
| F1（已验收指定边界） | 业务审计生产接线、relay confirms、工作队列/提示队列、退避/DLQ | ADR-0011；05 / P2-01、N06/N07；[F1 证据](evidence/F1-verification.md) | PG/MySQL 与真 RabbitMQ 两次通过；正式 auth+worker 上真实登录产生带 actor/target/outcome 的审计事实，两个 auth 副本各自收到 policy hint；broker 停机/恢复不丢事件；Kafka 仅适配器级验证，无真实 broker。消费收据/审计链并发与 Webhook 独立投递属 F2 |
| F2（已验收指定边界） | 消费收据、审计链头/序号事务、通知/Webhook 独立投递、可信检查点边界 | ADR-0011；05 / N08；[F2 证据](evidence/F2-verification.md) | PG/MySQL 各两次通过：并发不同/重复事件形成线性链且幂等，冲突 ID 隔离；一个 Webhook 失败不重发已成功目标，未到期重投不提前 ACK；正式 worker 上真实 outbox→审计/收据、独立 Webhook 重试与签名检查点通过；[服务端契约](../../contracts/F2-DELIVERY-RECEIPT-CONTRACT.md)。真实 SMTP/第三方接收端、Kafka broker、外部归档与最终部署属 G |
| G（已验收指定边界） | 完整外部 profile、TLS/CORS/Cookie、真实浏览器和独立进程、能力矩阵复跑 | 06；[G 证据](evidence/G-verification.md) | ECS 上以外部 HTTPS issuer + 自签证书 + 独立 auth/admin/worker/pages/console 复跑 C1/E1/E2/F1/F2 两次无 SKIP；浏览器完成登录、Secure host-only Cookie、SSO 授权码与 token 兑换、console 运行配置与未授权 401。真实公网域名/CA、K8s、mTLS、Kafka broker、MySQL 业务 profile、真实外部 IdP/通知仍保留 |

相邻批次可先完成共享 schema 和接口，再接线各服务；不能让 02 的正式登录验收等待尚未实现的 03/MFA 后，反过来用跳过 MFA 临时方案标成通过。

## 4. 第一批 A1 的具体修改和验证要求

关注 apps/auth-service/internal/policysnapshot 的 WarmUp/EnsureLoaded/Check/RolesFor，以及 main、gRPC、定时和消息入口。绑定点接受可信来源；已有匹配 context 复用，已有其他租户拒绝，缺 context 时仅从已确认的身份域/内部任务来源建立。保留 GormSource/QueryTenant 的隔离检查，不直接删除它来让启动通过。

先补真实生产装配的回归用例，再修编排。至少含：有种子启动、空库处理、普通角色冷加载、TTL 重载、显式失效、MQ/定时回调、相同/冲突 context。普通角色夹具必须有相应策略，不能全部用 superadmin 绕开策略加载。

远端基础命令：

~~~sh
/opt/iam-dev/bin/iam-dev ps
/opt/iam-dev/bin/iam-dev build
/opt/iam-dev/bin/iam-dev verify
/opt/iam-dev/bin/iam-dev auth
~~~

auth 入口是前台运行，另一个 SSH 会话核对 HTTP/gRPC 就绪、冷加载及真实数据库状态，保存启动日志；未修复前该命令的预期仍是原缺陷复现。上述 verify 包含原有跳过，A1 自己的前置夹具及指定测试不得跳过。A1 通过只关闭启动/装配缺陷，不关闭 MFA、协议或权限问题。

## 5. 共同模型与迁移原则

- 共享账号、资料乐观锁、凭据代际、认证器/恢复批次、认证保证和授权版本各自表达不同事实；不复用一个 bool 或 version 混合。
- 角色定义归属租户与作用域种类分别表达。组织角色必须明确来源成员和授予范围，租户角色不依赖组织归属，平台授权不从普通角色名称产生。
- 成员有效、暂停和已结束有独立生命周期；旧成员结束后重建不恢复授权。迁移不能证明来源或认证器已确认时，不凭标记自动放行。
- 普通无组织用户不自动停用，独立租户权限保留；普通组织管理员不能把他人加入自己组织后扩大可见集合。
- 密码/MFA 重置等凭据变更与代际、业务数据与授权版本/outbox 同事务；Redis 跨存储结果用操作记录及恢复状态机，不宣称分布式原子提交。
- 同次已提交管理动作重试不重复建号/分配，也不再次递增凭据代际撤销刚完成的新登录；不同参数不复用同一结果。
- 老 Token 缺少代际/保证时重新认证，不补当前值“兼容”。现有弱恢复码换新批次，不迁移成长期强凭据。
- 平台初始化由受控入口创建新平台主体，不仅凭 superadmin 名称转移旧业务账号；数据映射、回滚及恢复路径在验证库演练。

## 6. 最终夹具与证据

A、A1、B 组织；A 单组织、B 单组织、A/B 多组织、无组织及全部暂停账号；A 精确、A 继承、租户资料/身份/分配管理、受限目录委派、平台管理员等主体。另有 public/confidential RP、两设备/两浏览器、两个 auth 副本、模拟/实际外部身份源和故障开关。

每批记录源码提交/摘要、迁移和配置、具体夹具、完整命令、退出码、HTTP/RPC/数据库/消息证据、跳过及原因。验证后重跑第二次，清理用例自己创建的数据；开发库 iam 与验证库 iam_verify 的迁移更新分别确认，不能默认旧验证快照自动跟随。

关键负向门禁：假 tenant/org/owner、ID Token 或其他 audience 调管理接口、普通角色升平台、目录交叉组合、已收回权限用旧快照、旧认证升级新代际、MFA flag 冒充完成、结果缓存绕过撤销、未验证邮箱合并、非法登出回调及故障误报 401。

协议验收与应用接入契约分别记录：独立 RP 能登录不等于其离线本地会话支持即时撤销；接入当前权威授权或标准 Back-Channel 后再验实际资源访问。真实短信/邮件/LDAP/SAML/CAS 不能用模拟提供方结果替代。

## 7. 规则来源与参考

已确认规则见 ADR-0001～0009；用户授权下的默认选择见 ADR-0010/0011 及报告 01～06。项目选定值（128 位恢复码、30 秒结果回取、受限恢复、5 分钟挑战）与规范最低要求分别记录，不宣称所有取舍都是标准强制。

- [OAuth 2.0 Security BCP — RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html)：PKCE、redirect 精确匹配、客户端认证及刷新重放保护。
- [PKCE — RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html)、[JWT Access Token Profile — RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html)：S256 与 token 用途/audience。
- [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)、[RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)、[Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html)。
- [NIST SP 800-63B-4 Authenticators](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/)、[Recovery](https://pages.nist.gov/800-63-4/sp800-63b/events/)：一次性 OTP、多因素认证器及 saved recovery code（至少 64 位）的参考，本项目选 128 位。
- [OWASP MFA Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)。
- [RabbitMQ Confirms](https://www.rabbitmq.com/docs/confirms)、[Queues](https://www.rabbitmq.com/docs/queues)：confirm、ack、临时队列及至少一次投递语义。

当前交付是已定稿的规则、缺陷证据和实施计划。只有各批真实入口及最终故障矩阵完成，才更新对应问题为已修复/已验证或宣布 IAM 功能 work。
