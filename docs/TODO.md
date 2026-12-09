# 待实现与待验收清单

> 维护日期：2026-12-09
> 原则：以当前代码为准，区分具体缺口、待验收事项与候选能力；候选能力不代表开发承诺。已完成项移到 [ARCHITECTURE.md](ARCHITECTURE.md) 的实现记录或归档。
> 来源：代码现状（以代码为准）、[ARCHITECTURE.md](ARCHITECTURE.md) 中标注【远期】/「仍未实现」的条目，以及历史设计稿中尚未关闭的偏差。
> 项目约定：开发阶段不兼容旧数据、不留兼容壳；遵循 deep module（小接口 + 深实现）。
> **已核准的缺陷修复**（26 项，2026-12-05 全部核准排期，已全部完成）见 [设计评审报告](reviews/2026-12-05/design-review.md)；本文件不重复收录，重复项以评审报告为准。
> B3 的 R-08（group → role）已完成，见 [B3 设计评审](archive/2026-12-05/group-role-design-review.md)；B3a～B3d 均已完成（决策见 [ADR-0012](adr/0012-group-role-bindings.md)），真库用例待 DB 环境补跑。R-09（service account + client_credentials）已完成，设计见 [service-account-design.md](archive/2026-12-05/service-account-design.md)。
> B4 的 R-11/R-12 已完成；R-14 仅 DPoP 验证器/端点接入与 PAR 已交付，剩余 device_code、token_exchange、DPoP nonce、ReplayChecker 真库/Redis e2e、SDK 自动 DPoP 中间件见下方 **P1-A**。
> B5（R-16/R-17/R-18）全部完成，见 [B5 设计评审](archive/2026-12-05/b5-admin-plane-design.md)。B6（R-21～R-26）全部完成，见 [设计评审 §6.6](reviews/2026-12-05/design-review.md)；集中式判定预算见 [ARCHITECTURE §18.1](ARCHITECTURE.md#181-集中式判定接口的运行时预算2026-12-09)，实测 p99 与多副本 HA 仍在 **P1-B**。R-15/R-19/R-20 均已完成，000033/000034 已在 PG/MySQL `iam_verify` 实跑。

---

## P1-A — 已确认未实现（代码缺口）

### R-14 协议与 DPoP 补齐

来源：[design-review R-14 子项进度](reviews/2026-12-05/design-review.md#L379-L384)。

- **device_code（RFC 8628）**：未开始；需 device authorization 端点、`urn:ietf:params:oauth:grant-type:device_code` 轮询、`slow_down`/`expired_token` 语义与 CLI 验收。
- **token_exchange（RFC 8693）**：未开始；跨服务委托风险最高，按 RFC 独立排期。
- **DPoP nonce 挑战**：未实现；当前只校验 DPoP proof 与 `cnf.jkt`，没有 nonce 挑战/重放窗口。
- **ReplayChecker 真库/Redis 端到端用例**：未跑；生产装配已有 Redis ReplayChecker，但缺真实 Redis 的多实例去重验收。
- **资源端 SDK 自动提取 DPoP 头**：未实现；当前调用方需自行提供 proof，SDK 中间件没有自动提取/附加选项。

### 身份与前端

- **P1-6：`id_token_hint` / `login_hint` 预填**：后端已解析但未使用，`pages-web` 也没有预填逻辑；要么实现登录页预填，要么停止声明接受这两个参数。来源：[integration-authz-review P1-6](reviews/2026-12-09/integration-authz-review.md#L134-L136)。
- **自助联邦绑定 UI**：`federation_router` 已有绑定/解绑 API，但 `pages-web` 没有自助页面与入口。

### 邮件

- **退信处理**：未实现；需 DSN/提供商回调解析、退信原因归类与账号通知策略。
- **发送配额监控**：未实现；需按租户/域名统计发送量、配额余量与超限行为。
- **退信告警**：未实现；需告警规则、阈值与运维处置入口。

### 管理面

- **管理端会话代撤销**：未实现；需新增 session 级 gRPC RPC（当前 proto 只有 `GetSession`）、管理端路由与 console 页面；自助 `sessionmgmt` API 已存在。
- **自助会话/设备页面**：未实现；API 已具备，前端入口仍缺。

### 测试

- **浏览器 e2e 14 条失败**：需修复 `branding`、`flows`、`mfa-enroll`、`i18n` 等既有失败并取得全绿记录；不是单纯换环境补跑。
- **授权面全链路 e2e**：`demo-rp` 的授权码全链路需在真实依赖下跑通并留存记录（[规格书 §9](reviews/2026-12-09/implementation-spec.md#9-全局验收清单)）。

---

## P1-B — 外部依赖与部署验收待完成

本轮 3.1、3.3、1.3、第 2 项、第 4 项与 3.2 的代码和本地自动化验证已完成，见 [ARCHITECTURE.md](ARCHITECTURE.md) §15.1。第 9 轮架构深化的 13 个会话也已全部关闭，见 §15.10（逐会话记录已归档）。2026-12-05 核实的原「待核实」4 项（introspect/CORS/SDK、成员与平台授权、联邦绑定、静默认证）已关闭，见 §15.12。实际部署及外部依赖行为不包含在本地验证结果中。

下列验收不可由本地自动化替代：

- **邮件与消息**：真实 SMTP / broker、邮件实际到达、SPF/DKIM/DMARC、真实 Redis 限流计数与多实例 token CAS；退信处理、发送配额监控、退信告警的代码缺口见 P1-A。
- **部署与域名**：部署域名 DNS/TLS、公网域名与 CA、K8s 集群部署、gRPC mTLS、真实 Kafka broker、MySQL 业务 profile、多副本 HA。
- **浏览器与身份源**：真实外部 IdP/LDAP/SAML 对接、完整浏览器全链路 e2e 的真实依赖复跑。浏览器侧不再调用 introspect；资源端鉴权由服务端 `client_secret_basic` 调用 `/oauth2/authorize-check`；14 条 e2e 失败修复与自助联邦绑定 UI 见 P1-A。
- **授权面真库/全链路**：000036/000037 在 PG/MySQL 双库实跑、demo-rp 全链路 e2e 仍未见完成记录（[规格书 §9](reviews/2026-12-09/implementation-spec.md#9-全局验收清单)）。

本地单测、内存 adapter、mock 与真库指定批次验收只能证明代码路径与已声明的边界，不证明外部系统行为。

### 1.5 邮件可达性（运维前置）

来源：[ARCHITECTURE.md](ARCHITECTURE.md) §15.2～15.8、[测试环境邮件验收清单](email-delivery-acceptance.md)。

- 2026-12-04 用户确认目前只有测试环境，尚无验收收件邮箱；实际收件验收保持待办。
- 准备邮箱后，在测试部署验证注册、补验证、找回和改密通知的实际到达及链接可用性，检查 SPF/DKIM/DMARC、退信处理、发送配额监控。
- 验收：留存投递、失败告警及管理员兜底操作证据；SMTP 发送成功、通知入队和浏览器 mock 测试不能替代实际收件验收。退信/配额/告警代码缺口已拆入 P1-A。
- 管理员恢复兜底代码已具备；生产启用强制邮箱验证前完成部署及运维验收。

---

## 候选能力 — 需先确认需求或技术依据

来源：[ARCHITECTURE.md](ARCHITECTURE.md) §6.1、§11、§16.6～16.10；以下不是已批准的开发排期。

- ~~**原 P2 2.1：Go SDK 资源服务端 JWT 校验中间件与 HTTP introspection 客户端**~~：**2026-12-05 已完成**，从候选移出，见 [ARCHITECTURE.md](ARCHITECTURE.md) §15.11。本地 JWKS 验签按 ADR-0004 明确不做。
- **原 P2 2.3：RBAC `dom` 表示与逐元组权限缓存**：先证明现有隔离模型有缺口或有性能瓶颈，不为匹配文档表示而重写；缓存必须满足 [ADR-0004](adr/0004-authoritative-permission-revocation.md) 的即时权限收回要求。
- ~~**原 3.6：会话/设备管理**~~：**2026-12-05 自助侧 API 完成**，从候选移出，见 [ARCHITECTURE.md](ARCHITECTURE.md) §15.13。管理端代撤销与自助页面仍未实现，见 P1-A。
- **租户级配额（未实现）**：用户数/应用数/API QPS/邮件条数及超限告警、限流；生产 SaaS 按容量与滥用风险提前评估，明确超限行为（§16.9）。
- **权限申请审批流、临时提权、用户级委托代办、ABAC 扩展/ReBAC（未实现）**：先确认客户场景；基础 ABAC 与互斥角色 SoD 已交付（§15.16/§15.17），D2 的受控角色目录委派也已完成，但不等同于审批/临时提权/用户委托。
- **合规报表（未实现）**：明确适用客户与合规需求（§16.7）。GDPR 数据导出与遗忘权已实施，见 [ARCHITECTURE §16.7](ARCHITECTURE.md#167-审计与合规)；不再列为待办。
- **租户自助开通/降级、平台运营后台扩展（未实现）**：需产品决策；tenant 创建当前属平台运营动作，不放进 console-web，已有独立平台管理不属于从零开发（§16.9）。
- **异地多活、单元化、认证服务跨区部署（未实现）**：由可用性目标、区域要求与预算驱动（§16.10）。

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
