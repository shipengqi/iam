# archive/2026-11-30/ — 11-30 审查与实施轮（已全部验收，只读）

**结局：本轮的指定批次 A1～G 已于 2026-12-01 全部验收，没有待执行批次。** 本目录只作历史追溯：问题清单、实施过程、逐批验收证据和当时的接手步骤都保留原样，不再作为当前待办。

## 这一轮做了什么

| 阶段 | 内容 | 入口 |
|---|---|---|
| 审查 | 静态审查 + 设计分析，拆成 7 份专题，给出 P0/P1/P2/N 编号的问题清单 | [00 总览](00-OVERVIEW.md) |
| 计划 | 把缺陷编成 A1～G 十三个批次，定义每批的完成门禁与依赖顺序 | [07 分批计划](07-IMPLEMENTATION-PLAN.md) |
| 实施 | 逐批在本机改代码、同步到 ECS、在真实 PostgreSQL/Redis/RabbitMQ 上验收，每批留证据与续接记录 | [交接文档](IMPLEMENTATION-HANDOFF-2026-11-30.md) |
| 证据 | 每批的命令、退出码、夹具、失败与修正记录 | [evidence/](evidence/) |

专题编号：01 启动与租户准入、02 授权与数据范围、03 认证与凭据生命周期、04 OIDC 与管理链路、05 审计与 MQ 一致性、06 部署验收、07 实施计划。

## 批次与产出

| 批次 | 主题 | 仍要照着实现的契约 |
|---|---|---|
| A1 / A2 | 租户 context 启动与冷加载、准入生命周期、限流 | — |
| B1～B3 | 共同持久模型、平台身份与授权作用域、事务提交与权威快照 | — |
| C1～C4 | OIDC 协议、认证上下文与 MFA、撤销范围与刷新、联邦绑定 | [C1](../../contracts/OIDC-C1-CONTRACT.md)、[C2](../../contracts/C2-AUTH-CONTRACT.md)、[C3](../../contracts/C3-REVOCATION-REFRESH-CONTRACT.md)、[C4](../../contracts/C4-FEDERATED-BINDING-CONTRACT.md) |
| D1 / D2 | 数据范围与成员视图、委派与建号分配 | [D1](../../contracts/D1-DATA-SCOPE-CONTRACT.md)、[D2](../../contracts/D2-DELEGATION-PROVISIONING-CONTRACT.md) |
| E1 / E2 | 管理提交与客户端登记、登出与 Back-Channel | [E1](../../contracts/E1-ADMIN-CLIENT-CONTRACT.md)、[E2](../../contracts/E2-LOGOUT-BACKCHANNEL-CONTRACT.md) |
| F1 / F2 | 可靠事件交付与审计接线、消费收据与审计链 | [F1](../../contracts/F1-EVENT-DELIVERY-CONTRACT.md)、[F2](../../contracts/F2-DELIVERY-RECEIPT-CONTRACT.md) |
| G | 外部 HTTPS profile 与部署接线 | [G](../../contracts/G-DEPLOYMENT-CONTRACT.md) |

契约已移入 [contracts/](../../contracts/README.md)，因为它们描述的行为仍然有效，不随轮次过期。

## 本轮明确没有验收的部分

公网域名与 CA、ICP 备案、K8s 集群部署、gRPC mTLS、真实 Kafka broker、MySQL 业务 profile、真实外部 IdP/LDAP/SAML、真实 SMTP/短信、多副本 HA。这些需要新建独立验收记录，先固定受维护镜像摘要与证书/密钥流程，再按 [06 部署验收](06-DEPLOYMENT-ACCEPTANCE.md) 重跑主链路与故障矩阵。

## 读这些文件时注意

- 文中“当前”“待实现”“下一批”都是**当时**的语境，以本页的结局说明为准。
- 交接文档 §8 的续接记录是逐 session 追加的流水账，最后一条才是本轮终点。
- 证据目录里的原始失败日志是刻意保留的，用于追溯缺陷，不要当作现状。
