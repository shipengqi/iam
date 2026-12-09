# 待实现与待验收清单

> 维护日期：2026-12-09
> 原则：以当前代码为准，区分具体缺口、待验收事项与候选能力；候选能力不代表开发承诺。已完成项移到 [ARCHITECTURE.md](ARCHITECTURE.md) 的实现记录或归档。
> 来源：代码现状（以代码为准）、[ARCHITECTURE.md](ARCHITECTURE.md) 中标注【远期】/「仍未实现」的条目，以及历史设计稿中尚未关闭的偏差。
> 项目约定：开发阶段不兼容旧数据、不留兼容壳；遵循 deep module（小接口 + 深实现）。
> **已核准的缺陷修复**（26 项，2026-12-05 全部核准排期）见 [设计评审报告](reviews/2026-12-05/design-review.md)，按其 §6 批次推进；本文件不重复收录，重复项以评审报告为准。
> B3 的 R-08（group → role）已完成设计评审并定案，见 [B3 设计评审](reviews/2026-12-05/group-role-design-review.md)；按 B3a～B3d 顺序实施。**B3a～B3d 均已完成**（§7/§8/§9/§10；决策见 [ADR-0012](adr/0012-group-role-bindings.md)）；真库用例待 DB 环境补跑。**R-09（service account + client_credentials）已完成**，设计见 [service-account-design.md](reviews/2026-12-05/service-account-design.md)。B4 的 R-11/R-12 已完成（§6.4）；R-14 的 DPoP 验证器与端点接入（cnf.jkt + introspect / authorize-check 持有证明）已交付；PAR 已交付（2026-12-09，RFC 9126 + RFC 8414），device code/token exchange 按 RFC 逐项排期。**B5（R-16/R-17/R-18）全部完成**，设计与实施记录见 [B5 设计评审](reviews/2026-12-05/b5-admin-plane-design.md)；真库验证见该文档 §5。**B6（R-21～R-26）全部完成**，实施记录见 [设计评审 §6.6](reviews/2026-12-05/design-review.md)；集中式 introspect 的运行时预算已落盘至 [可用性预算](contracts/INTROSPECT-AVAILABILITY-BUDGET.md)，实测 p99 与多副本 HA 仍在下列 P1 外部验收项。**补排的 R-15（域名驱动租户发现）、R-19（语义化权限码鉴权）、R-20（deny 优先与 SoD）均已完成**，记录见 [设计评审 §6.7～§6.9](reviews/2026-12-05/design-review.md)；000033/000034 已在 PG/MySQL `iam_verify` 实跑，R-20 双库真库用例通过。

---

## P1 — 外部依赖与部署验收待完成

本轮 3.1、3.3、1.3、第 2 项、第 4 项与 3.2 的代码和本地自动化验证已完成，见 [ARCHITECTURE.md](ARCHITECTURE.md) §15.1。第 9 轮架构深化的 13 个会话也已全部关闭，见 §15.10（逐会话记录已归档）。2026-12-05 核实的原「待核实」4 项（introspect/CORS/SDK、成员与平台授权、联邦绑定、静默认证）已关闭，见 §15.12。实际部署及外部依赖行为不包含在本地验证结果中。

下列验收不可由本地自动化替代：

- **邮件与消息**：真实 SMTP / broker、邮件实际到达与退信、发送配额监控与退信告警、真实 Redis 限流计数与多实例 token CAS。
- **部署与域名**：部署域名 DNS/TLS、公网域名与 CA、K8s 集群部署、gRPC mTLS、真实 Kafka broker、MySQL 业务 profile、多副本 HA。
- **浏览器与身份源**：完整浏览器 e2e（本机既有 14 条依赖相关失败，需换环境补跑）、真实外部 IdP/LDAP/SAML 对接与自助联邦绑定 UI。浏览器侧不再调用 introspect；资源端鉴权由服务端 `client_secret_basic` 调用 `/oauth2/authorize-check`。

本地单测、内存 adapter、mock 与真库指定批次验收只能证明代码路径与已声明的边界，不证明外部系统行为。

### 1.5 邮件可达性（运维前置）

来源：[ARCHITECTURE.md](ARCHITECTURE.md) §15.2～15.8、[测试环境邮件验收清单](email-delivery-acceptance.md)。

- 2026-12-04 用户确认目前只有测试环境，尚无验收收件邮箱；实际收件验收保持待办。
- 准备邮箱后，在测试部署验证注册、补验证、找回和改密通知的实际到达及链接可用性，检查 SPF/DKIM/DMARC、退信处理、发送配额监控。
- 验收：留存投递、失败告警及管理员兜底操作证据；SMTP 发送成功、通知入队和浏览器 mock 测试不能替代实际收件验收。缺失的退信/监控能力拆成具体待办。
- 管理员恢复兜底代码已具备；生产启用强制邮箱验证前完成部署及运维验收。

---

## 候选能力 — 需先确认需求或技术依据

来源：[ARCHITECTURE.md](ARCHITECTURE.md) §6.1、§11、§16.6～16.10；以下不是已批准的开发排期。

- ~~**原 P2 2.1：Go SDK 资源服务端 JWT 校验中间件与 HTTP introspection 客户端**~~：**2026-12-05 已完成**，从候选移出，见 [ARCHITECTURE.md](ARCHITECTURE.md) §15.11。本地 JWKS 验签按 ADR-0004 明确不做。
- **原 P2 2.3：RBAC `dom` 表示与逐元组权限缓存**：先证明现有隔离模型有缺口或有性能瓶颈，不为匹配文档表示而重写；缓存必须满足 [ADR-0004](adr/0004-authoritative-permission-revocation.md) 的即时权限收回要求。
- ~~**原 3.6：会话/设备管理**~~：**2026-12-05 自助侧完成**，从候选移出，见 [ARCHITECTURE.md](ARCHITECTURE.md) §15.13。管理端代撤销（需新增 session 级 gRPC RPC）与自助页面属独立需求，暂不排期。
- **租户级配额**：用户数/应用数/API QPS/邮件条数及超限告警、限流；生产 SaaS 按容量与滥用风险提前评估，明确超限行为（§16.9）。
- 权限申请审批流、临时提权、委托代办、ABAC 扩展/ReBAC：先确认客户场景；基础 ABAC 与互斥角色 SoD 已交付（§15.16/§15.17），不属于从零实现（§16.6）。
- 合规报表、GDPR 数据导出与遗忘权流程：明确适用客户与合规需求（§16.7）。
- 租户自助开通/降级、平台运营后台扩展：需产品决策；tenant 创建当前属平台运营动作，不放进 console-web，已有独立平台管理不属于从零开发（§16.9）。
- 异地多活、单元化、认证服务跨区部署：由可用性目标、区域要求与预算驱动（§16.10）。

---

## 明确不做（避免重新拾起）

- **短信找回/短信验证**：`sms.Sender` / `AliyunSender` / `notify.Delivery` sms 分支已具备，账号恢复侧固定 `Channel="email"`；用户 2026-12-03 确认暂不做。
- **多租户 loop 之外的租户自助开通**：见 ARCHITECTURE §16.9【远期】与项目长期约定。
- **旧接口兼容层**：开发阶段不兼容旧数据、不留 deprecated 包装。

---

## 维护提示

- 完成某项后：从本文件删除，把结论写进 `ARCHITECTURE.md` 的对应章节或新 ADR；若是轮次产物，用 `git mv` 移入 `archive/<日期>/`。
- 新增待办时写清楚**来源链接**与**验收口径**，不要只写「待完善」。
- 不仅根据架构文档的旧“未实现”标记新增待办；待验收不等于未实现，候选能力不等于已批准开发。
