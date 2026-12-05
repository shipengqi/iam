# 待实现与待验收清单

> 维护日期：2026-12-05
> 原则：以当前代码为准，区分具体缺口、待验收事项与候选能力；候选能力不代表开发承诺。已完成项移到 [ARCHITECTURE.md](ARCHITECTURE.md) 的实现记录或归档。
> 来源：代码现状（以代码为准）、[ARCHITECTURE.md](ARCHITECTURE.md) 中标注【远期】/「仍未实现」的条目，以及历史设计稿中尚未关闭的偏差。
> 项目约定：开发阶段不兼容旧数据、不留兼容壳；遵循 deep module（小接口 + 深实现）。

---

## P1 — 邮件可达性待验收

本轮 3.1、3.3、1.3、第 2 项、第 4 项与 3.2 的代码和本地自动化验证已完成，见 [ARCHITECTURE.md](ARCHITECTURE.md) §15.1。第 9 轮架构深化的 13 个会话也已全部关闭，见 §15.10（逐会话记录已归档）。实际部署及外部邮件可达性不包含在本地验证结果中。

下列验收不可由本地自动化替代：真实 Redis 的限流计数与多实例 token CAS、真实 SMTP / broker、邮件实际到达与退信、部署域名 DNS/TLS，以及完整浏览器 e2e（本机既有 14 条依赖相关失败，需换环境补跑）。本地单测、内存 adapter 与 mock 只能证明代码路径，不证明外部系统行为。

### 1.5 邮件可达性（运维前置）

来源：[ARCHITECTURE.md](ARCHITECTURE.md) §15.2～15.8、[测试环境邮件验收清单](email-delivery-acceptance.md)。

- 2026-12-04 用户确认目前只有测试环境，尚无验收收件邮箱；实际收件验收保持待办。
- 准备邮箱后，在测试部署验证注册、补验证、找回和改密通知的实际到达及链接可用性，检查 SPF/DKIM/DMARC、退信处理、发送配额监控。
- 验收：留存投递、失败告警及管理员兜底操作证据；SMTP 发送成功、通知入队和浏览器 mock 测试不能替代实际收件验收。缺失的退信/监控能力拆成具体待办。
- 管理员恢复兜底代码已具备；生产启用强制邮箱验证前完成部署及运维验收。

---

## 待核实 — 已有实现，只补真实剩余缺口

先核对代码与既有验收记录，不能再按“整项未实现”排期。确有缺口时拆为具体待办；否则更新实现记录并删除本节对应项。

| 原项 | 当前依据 | 下一步核实与验收 |
|---|---|---|
| P2 2.2：HTTP introspect、CORS、限流与 JS/React SDK | [OIDC 路由](../apps/auth-service/internal/handler/oidc_handler.go) 已注册限流后的 introspect；auth/admin Build 已接 CORS；JS/React SDK 已有认证流程 | 核对所需 HTTP 鉴权 SDK 封装及浏览器跨域、错误处理，不重建已有端点和中间件 |
| P2 2.4：成员有效性、数据范围、委派、独立平台管理 | [ARCHITECTURE.md](ARCHITECTURE.md) §15 记录 A1～G 已验收；已有 [membership](../packages/go/platform/membership/store.go)、[platformauth](../packages/go/platform/platformauth/store.go) 实现 | 对照 [ADR-0002](adr/0002-independent-platform-administration.md)、[ADR-0003](adr/0003-controlled-role-delegation.md) 及既有验收证据识别剩余边界 |
| P2 2.5：联邦身份绑定 | [BindingStore](../packages/go/platform/federation/binding.go) 已有绑定数据处理与事务 | 对照 [ADR-0010](adr/0010-explicit-federated-identity-linking.md) 核实真实身份源验收、并发与冲突边界，补缺失证据或具体缺口 |
| P2 2.6：静默认证、补充认证与受限流程 | [OIDC 路由](../apps/auth-service/internal/handler/oidc_handler.go) 已有 `prompt=none`、授权事务与补充认证判定 | 对照 [ADR-0008](adr/0008-unified-authentication-context.md) 验收完整前后端衔接，区分协议实现与交互缺口 |

---

## 候选能力 — 需先确认需求或技术依据

来源：[ARCHITECTURE.md](ARCHITECTURE.md) §6.1、§11、§16.6～16.10；以下不是已批准的开发排期。

- ~~**原 P2 2.1：Go SDK 资源服务端 JWT 校验中间件与 HTTP introspection 客户端**~~：**2026-12-05 已完成**，从候选移出，见 [ARCHITECTURE.md](ARCHITECTURE.md) §15.11。本地 JWKS 验签按 ADR-0004 明确不做。
- **原 P2 2.3：RBAC `dom` 表示与逐元组权限缓存**：先证明现有隔离模型有缺口或有性能瓶颈，不为匹配文档表示而重写；缓存必须满足 [ADR-0004](adr/0004-authoritative-permission-revocation.md) 的即时权限收回要求。
- **原 3.6：会话/设备管理**：独立确认用户查看设备、撤销会话需求与现有存储能力，明确 API 和自助页面范围。
- **原 3.6：密码历史**：独立确认客户安全要求、历史保留与校验规则、数据模型和生命周期。
- **原 3.6：Argon2id 切换**：独立评估密码哈希安全、资源成本与切换方案，不与设备页或密码历史捆绑。
- **租户级配额**：用户数/应用数/API QPS/邮件条数及超限告警、限流；生产 SaaS 按容量与滥用风险提前评估，明确超限行为（§16.9）。
- 权限申请审批流、临时提权、SoD、委托代办、ABAC 扩展/ReBAC：先确认客户场景；已有基础 ABAC 及其管理页不属于从零实现 ABAC（§16.6）。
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
