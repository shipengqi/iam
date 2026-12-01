# docs 目录索引

本目录只分四类，按“现在是否要照它做事”划分，不按日期。

## 现在在用的（顶层）

| 文件 | 作用 | 什么时候读 |
|---|---|---|
| [IMPLEMENTATION-HANDOFF-2026-11-30.md](IMPLEMENTATION-HANDOFF-2026-11-30.md) | **唯一实施入口**：接手顺序、批次依赖、验收门禁、续接记录 | 每个新 session 的第一份 |
| [ARCHITECTURE.md](ARCHITECTURE.md) | 设计真相源：服务边界、RBAC 模型、存储分层、安全基线 | 判断“应该是什么样” |
| [REMOTE-DEV-ENV.md](REMOTE-DEV-ENV.md) | 远端 ECS 开发环境：连接、工具链、服务、实测记录 | 连接或恢复环境 |
| [OIDC-C1-CONTRACT.md](OIDC-C1-CONTRACT.md) | C1 已验收的 OIDC 接入契约 | 改 OIDC / 接入新 RP |

## 子目录

| 目录 | 内容 | 性质 |
|---|---|---|
| [adr/](adr/) | ADR-0001～0011，账号/成员、平台管理、委派、撤销、凭据代际、MFA、联邦、事务事件 | **生效决策**，改规则前必读 |
| [reviews/2026-11-30/](reviews/2026-11-30/00-OVERVIEW.md) | 当前轮审查：00 总览、01～07 专题与实施计划、C2/C3/C4/D1/D2/E1/E2/F1/F2/G 契约、`evidence/` 验收证据 | **当前待办与证据** |
| [design/](design/) | 7 份已落地模块的设计稿（准入 seam、一次性凭据、MFA、会话签发、前端数据模块、console-web） | 设计依据，**不是现状**；符号可能已变 |
| [archive/2026-11-29/](archive/2026-11-29/) | 11-29 轮：旧 HANDOFF、AUDIT-GAPS、代码体检、原架构复核 + 原始证据 | **只读历史**，仅用于追溯 |

## 三条容易踩的坑

1. **旧 HANDOFF 不是现状。** 顶层没有 `HANDOFF.md`；`archive/2026-11-29/HANDOFF.md` 是 11-28～29 的演进记录。`ARCHITECTURE.md` 里“详见 HANDOFF §4.x”这类引用都指向归档文件。
2. **两套编号不兼容。** 归档的 `AUDIT-GAPS.md` 用 `P0-1 / P1-1`，当前轮用 `P0-01 / P1-01`，且问题集合不同。跟踪进度只用 `reviews/2026-11-30/` 的编号。
3. **设计稿写的是当时的代码。** `design/` 下的文档描述落地时的形态，例如 `tenant-admission-design.md` 里的 `ConfigReader` 已按 `tenant-admission-seam-design.md` 删除。以代码为准。

## 维护约定

- 顶层只放“现在要照它做事”的文件；新增一批文档时先建 `reviews/<日期>/`，不要平铺到顶层。
- 一轮结束、被下一轮取代后，整轮移入 `archive/<日期>/`（用 `git mv`，保留历史），并在文件头加“已被取代”横幅，写明取代者。
- 归档不删除证据。原始失败日志、复现源码、验收清单是缺陷可追溯的前提，不因“过时”而丢弃。
- 移入归档时同步修正交叉链接；`grep -rn` 检查旧路径是否还有残留。
