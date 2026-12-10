# contracts/ — 已验收的服务端接口契约

这些文件记录的是**代码里已经实现、并在真实依赖下验收过**的接口事实，用于接入方（RP、SDK、管理端、运维）照着实现，不是需求或设计草案。

判断“现在是什么样”以代码和测试为准；判断“应该是什么样”见 [ARCHITECTURE.md](../ARCHITECTURE.md) 与 [ADR](../adr/0001-separate-account-and-organization-membership.md)。各契约的验收证据见下表；2026-11-30 批次证据在 [archive/2026-11-30/evidence/](../archive/2026-11-30/evidence/)。

| 契约 | 覆盖范围 | 验收证据 |
|---|---|---|
| [OIDC-C1-CONTRACT.md](OIDC-C1-CONTRACT.md) | C1：Discovery/Token/Userinfo 顶层响应、client 登记、PKCE S256、用途与 audience、nonce/state、回调校验 | [C1](../archive/2026-11-30/evidence/C1-verification.md) |
| [C2-AUTH-CONTRACT.md](C2-AUTH-CONTRACT.md) | C2：统一认证上下文（方法/因子/时间/代际）、受限首登绑定、恢复码、SSO 关闭时的一次性授权事务 | [C2](../archive/2026-11-30/evidence/C2-verification.md) |
| [C3-REVOCATION-REFRESH-CONTRACT.md](C3-REVOCATION-REFRESH-CONTRACT.md) | C3：撤销目标（account/session/family/token）、持久 credential_version、刷新条件提交与 30 秒结果回取 | [C3](../archive/2026-11-30/evidence/C3-verification.md) |
| [C4-FEDERATED-BINDING-CONTRACT.md](C4-FEDERATED-BINDING-CONTRACT.md) | C4：外部身份稳定绑定、禁止邮箱隐式合并、JIT 默认关闭、自助绑定双向确认、管理端映射 | [C4](../archive/2026-11-30/evidence/C4-verification.md) |
| [D1-DATA-SCOPE-CONTRACT.md](D1-DATA-SCOPE-CONTRACT.md) | D1：按资源+动作推导数据范围、成员列表/总数/导出同范围、MemberView 字段投影 | [D1](../archive/2026-11-30/evidence/D1-verification.md) |
| [D2-DELEGATION-PROVISIONING-CONTRACT.md](D2-DELEGATION-PROVISIONING-CONTRACT.md) | D2：目录发布/撤回、grant/revoke 编排、建号与成员分配分开授权 | [D2](../archive/2026-11-30/evidence/D2-verification.md) |
| [E1-ADMIN-CLIENT-CONTRACT.md](E1-ADMIN-CLIENT-CONTRACT.md) | E1：应用 CRUD 与 secret 轮换、logout-all、建号事务、前端/SDK 错误码与状态映射 | [E1](../archive/2026-11-30/evidence/E1-verification.md) |
| [E2-LOGOUT-BACKCHANNEL-CONTRACT.md](E2-LOGOUT-BACKCHANNEL-CONTRACT.md) | E2：精确登出回调、client_hint/state、Back-Channel 登记与签名重试 | [E2](../archive/2026-11-30/evidence/E2-verification.md) |
| [F1-EVENT-DELIVERY-CONTRACT.md](F1-EVENT-DELIVERY-CONTRACT.md) | F1：outbox/relay、publisher confirm、退避与死信、审计先持久后交付凭据 | [F1](../archive/2026-11-30/evidence/F1-verification.md) |
| [F2-DELIVERY-RECEIPT-CONTRACT.md](F2-DELIVERY-RECEIPT-CONTRACT.md) | F2：消费收据同事务、审计链头与序号、通知/Webhook 独立投递记录、签名检查点 | [F2](../archive/2026-11-30/evidence/F2-verification.md) |
| [G-DEPLOYMENT-CONTRACT.md](G-DEPLOYMENT-CONTRACT.md) | G：外部 HTTPS profile、host-only Secure Cookie、受控代理、CORS/WebAuthn、Kafka TLS/SASL、Chart 与前端发布接线 | [G](../archive/2026-11-30/evidence/G-verification.md) |
| [PERMISSION-POINT-CONTRACT.md](PERMISSION-POINT-CONTRACT.md) | 应用自助注册权限点、scope 参与判定、RFC 9728 域名验证与自定义 audience 开放 | [ADR-0013](../adr/0013-resource-owned-permissions-and-audience-verification.md)、[ARCHITECTURE §18](../ARCHITECTURE.md#18-2026-12-09-授权面实施记录)；双库真库验收见 [TODO P1-B](../TODO.md) |
| [APP-BRANDING-CONTRACT.md](APP-BRANDING-CONTRACT.md) | 公开品牌端点的 `client_id`、三条应用品牌管理端点、字段级回落与草稿/发布语义、错误与资产 URL 规则 | [ADR-0014](../adr/0014-app-level-branding-overlay.md)、[ARCHITECTURE §20](../ARCHITECTURE.md#20-应用级品牌覆盖-2026-12-10)；测试见文末“验收锚点” |

## 边界

- 契约描述的是**已验收范围**。公网域名/CA、K8s 集群、gRPC mTLS、真实 Kafka broker、MySQL 业务 profile、真实外部 IdP/邮件/短信、多副本 HA 不在其中，扩展前需另建验收记录。
- 契约不替代代码：字段默认值、错误码和拒绝条件以当前实现与测试为准，发现不一致先改代码再改这里。
