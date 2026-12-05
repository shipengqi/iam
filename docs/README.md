# docs 目录索引

本目录按“现在是否要照它做事”划分，不按日期。

## 现在在用的

| 位置 | 作用 | 什么时候读 |
|---|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | 设计真相源：服务边界、RBAC/ABAC 模型、存储分层、安全基线 | 判断“应该是什么样” |
| [contracts/](contracts/README.md) | C1～G 已验收的服务端接口契约（OIDC、认证、撤销、联邦、数据范围、委派、管理端、登出、事件交付、部署接线） | 改协议、接入 RP/SDK、改管理端行为 |
| [adr/](adr/0001-separate-account-and-organization-membership.md) | ADR-0001～0011 生效决策 | 改领域或安全规则前必读 |
| [REMOTE-DEV-ENV.md](REMOTE-DEV-ENV.md) | 远端 ECS 开发环境与常驻容器测试环境：连接、工具链、服务、部署、实测记录 | 连接、部署或恢复环境 |
| [TODO.md](TODO.md) | 待实现事项清单：按优先级列出未做项、来源与验收口径 | 规划下一轮工作前 |

## 历史（只读，不照它做事）

| 位置 | 内容 | 性质 |
|---|---|---|
| [design/](design/README.md) | 仍在使用的设计稿：console-web 视觉基线 | 设计依据，**不是现状** |
| [archive/design/](archive/design/README.md) | 7 份已落地设计稿（账号恢复、准入 seam、一次性凭据、MFA、会话签发、前端数据模块等） | 只读历史；符号可能已变 |
| [archive/2026-12-04/P2-REVIEW-AND-PLAN.md](archive/2026-12-04/P2-REVIEW-AND-PLAN.md) | 2026-12-04 P2 评审与逐批实施记录，批次 0～6 全部完成 | 已完成轮次，**只读历史**；现状看 ARCHITECTURE §15.2～15.8 |
| [archive/2026-12-04/01-HANDOFF.md](archive/2026-12-04/01-HANDOFF.md) | 第 9 轮架构深化交接：13 个会话全部实施完成（10 候选 + 11 项附带发现） | 已完成轮次，**只读历史**；现状看 ARCHITECTURE §15.10 |
| [archive/2026-11-30/](archive/2026-11-30/README.md) | 11-30 审查轮：00 总览、01～07 专题与分批计划、B1 准备、交接文档、`evidence/` 逐批验收证据 | 已完成轮次，**只读历史** |
| [archive/2026-11-29/](archive/2026-11-29/) | 11-29 轮：旧 HANDOFF、AUDIT-GAPS、代码体检、原架构复核 + 原始证据 | 已被取代，**只读历史** |

## 三条容易踩的坑

1. **顶层没有 HANDOFF 了。** 11-30 轮的交接文档在 [archive/2026-11-30/IMPLEMENTATION-HANDOFF-2026-11-30.md](archive/2026-11-30/IMPLEMENTATION-HANDOFF-2026-11-30.md)，它记录的是那一轮的接手步骤与续接日志，不是当前待办；该轮指定批次已全部验收，当前待办以 [TODO.md](TODO.md) 为准。`ARCHITECTURE.md` 里“详见 HANDOFF §4.x”指向的是更早的 [archive/2026-11-29/HANDOFF.md](archive/2026-11-29/HANDOFF.md)。
2. **三套编号不兼容。** 归档的 `AUDIT-GAPS.md` 用 `P0-1 / P1-1`，11-30 轮用 `P0-01 / P1-01`，批次用 `A1～G`；问题集合各不相同，不要混用。
3. **设计稿写的是当时的代码。** 归档的 `archive/design/tenant-admission-design.md` 里仍有已删除的 `ConfigReader`；以代码为准。

## 维护约定

- 顶层只放“现在要照它做事”的文件；新增一批文档时先建 `reviews/<日期>/`，不要平铺到顶层。2026-12-04 的 P2 评审轮与第 9 轮架构深化均已完成，归档在 `archive/2026-12-04/`。
- 一轮结束、被下一轮取代或已全部验收后，整轮移入 `archive/<日期>/`（用 `git mv`，保留历史），并在文件头加横幅，写明结局与取代者。
- 已验收且后续仍要照着实现的接口契约移入 `contracts/`，不随轮次归档。
- 归档不删除证据。原始失败日志、复现源码、验收清单是缺陷可追溯的前提，不因“过时”而丢弃。
- 移动文件后必须重算相对链接；`grep -rn` 检查旧路径是否还有残留。
