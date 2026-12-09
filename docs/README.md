# docs 目录索引

本目录按“现在是否要照它做事”划分，不按日期。

## 现在在用的

| 位置 | 作用 | 什么时候读 |
|---|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | 设计真相源：服务边界、RBAC/ABAC 模型、存储分层、安全基线 | 判断“应该是什么样” |
| [contracts/](contracts/README.md) | C1～G 已验收契约及权限点/域名验证接入契约（OIDC、认证、撤销、联邦、数据范围、委派、管理端、登出、事件交付、部署接线、应用权限点） | 改协议、接入 RP/SDK、改管理端行为 |
| [adr/](adr/0001-separate-account-and-organization-membership.md) | ADR-0001～0013 生效决策 | 改领域或安全规则前必读 |
| [REMOTE-DEV-ENV.md](REMOTE-DEV-ENV.md) | 远端 ECS 开发环境与常驻容器测试环境：连接、工具链、服务、部署、实测记录 | 连接、部署或恢复环境 |
| [TODO.md](TODO.md) | 待实现事项清单：按优先级列出未做项、来源与验收口径 | 规划下一轮工作前 |

## 配置生效 e2e 分层

「管理台配置 → 托管页生效」由三层覆盖，按成本从低到高：

| 层 | 命令 | 覆盖 | 是否进 CI |
|---|---|---|---|
| L1 契约 | `make test-e2e-cross-app` | 两端共享假后端；管理台真实点击保存/发布，托管页断言渲染；品牌草稿不可见 | 是 |
| L2 真库 | `make test-e2e-config` | admin 真写策略/品牌草稿/发布 → auth-service 公开端点读；policy_version 对账、fail-closed、草稿元数据不泄漏 | 是（需先应用 migrations） |
| L3 全栈 | `make test-e2e-full` | 真实 PG/Redis + 两个 Go 服务 + 真实 OIDC 登录 + 浏览器闭环；含第三方应用接入链路 | 否，手动 |

L2 通过 `scripts/e2e-config.sh` 把两个 Go 测试用同一个 `E2E_CONFIG_TENANT` 串成链路；L1 的共享状态在 `apps/console-web/e2e-cross-app/shared-backend.ts`，公开投影与 `auth-service/internal/handler/public_router.go` 对齐。L3 每次运行会重建独立的 `iam_e2e` 数据库（不碰开发库），用 `configs/seed.e2e.json` 预置独立租户，明文密码仅限本地开发。任何一层出现「需要 sleep 等待生效」都视为缺陷：配置靠版本对账即时可见，品牌发布后公开端点无缓存。

L3 同时覆盖**第三方接入**：`apps/demo-rp` 是一个独立源（4184）的最小应用，只用 `@iam/sdk-js` 的公开 API（`hostedLoginURL()` / `completeHostedLogin()`）接托管登录页；`apps/console-web/e2e-full-stack/demo-rp.spec.ts` 断言整条授权码流——跳转落在 4183、握手带齐 PKCE 且 verifier 不出本域、回调 code 被消费、token 由 auth-service 签发、userinfo 能读到自己的 subject。它是「外部应用能否接进来」的唯一真实证据：不依赖 console-web 的任何私有拼装逻辑。

## 历史（只读，不照它做事）

| 位置 | 内容 | 性质 |
|---|---|---|
| [archive/2026-12-06/](archive/2026-12-06/) | 初始化与认证授权链路复审：默认种子、ECS 部署顺序、OIDC 授权码/Refresh、SSO 关闭、MFA 首登与退出 | 已完成轮次，**只读历史**；环境操作看 [REMOTE-DEV-ENV.md](REMOTE-DEV-ENV.md) |
| [archive/2026-12-05/](archive/2026-12-05/) | B3 group→role、R-09 service account、B5 管理面三项专题的设计与实施记录 | 已完成轮次，**只读历史**；现状看 [ARCHITECTURE.md](ARCHITECTURE.md) 与 [TODO.md](TODO.md) |
| [archive/design/](archive/design/README.md) | 9 份已落地设计稿（console-web 视觉基线、验证码行为类型、账号恢复、准入 seam、一次性凭据、MFA、会话签发等） | 只读历史；符号可能已变 |
| [archive/2026-12-04/P2-REVIEW-AND-PLAN.md](archive/2026-12-04/P2-REVIEW-AND-PLAN.md) | 2026-12-04 P2 评审与逐批实施记录，批次 0～6 全部完成 | 已完成轮次，**只读历史**；现状看 ARCHITECTURE §15.2～15.8 |
| [archive/2026-12-04/01-HANDOFF.md](archive/2026-12-04/01-HANDOFF.md) | 第 9 轮架构深化交接：13 个会话全部实施完成（10 候选 + 11 项附带发现） | 已完成轮次，**只读历史**；现状看 ARCHITECTURE §15.10 |
| [archive/2026-11-30/](archive/2026-11-30/README.md) | 11-30 审查轮：00 总览、01～07 专题与分批计划、B1 准备、交接文档、`evidence/` 逐批验收证据 | 已完成轮次，**只读历史** |
| [archive/2026-11-29/](archive/2026-11-29/) | 11-29 轮：旧 HANDOFF、AUDIT-GAPS、代码体检、原架构复核 + 原始证据 | 已被取代，**只读历史** |

## 三条容易踩的坑

1. **顶层没有 HANDOFF 了。** 11-30 轮的交接文档在 [archive/2026-11-30/IMPLEMENTATION-HANDOFF-2026-11-30.md](archive/2026-11-30/IMPLEMENTATION-HANDOFF-2026-11-30.md)，它记录的是那一轮的接手步骤与续接日志，不是当前待办；该轮指定批次已全部验收，当前待办以 [TODO.md](TODO.md) 为准。`ARCHITECTURE.md` 里“详见 HANDOFF §4.x”指向的是更早的 [archive/2026-11-29/HANDOFF.md](archive/2026-11-29/HANDOFF.md)。
2. **三套编号不兼容。** 归档的 `AUDIT-GAPS.md` 用 `P0-1 / P1-1`，11-30 轮用 `P0-01 / P1-01`，批次用 `A1～G`；问题集合各不相同，不要混用。
3. **设计稿写的是当时的代码。** 归档的 `archive/design/tenant-admission-design.md` 里仍有已删除的 `ConfigReader`；以代码为准。

## 维护约定

- 顶层只放“现在要照它做事”的文件；新增一批文档时先建 `reviews/<日期>/`，不要平铺到顶层。2026-12-04 的 P2 评审轮、第 9 轮架构深化，以及 2026-12-05/06 的已完成专题均已归档；`design-review.md` 因 R-14 尚未收口暂留 `reviews/2026-12-05/`。
- 一轮结束、被下一轮取代或已全部验收后，整轮移入 `archive/<日期>/`（用 `git mv`，保留历史），并在文件头加横幅，写明结局与取代者。
- 已验收且后续仍要照着实现的接口契约移入 `contracts/`，不随轮次归档。
- 归档不删除证据。原始失败日志、复现源码、验收清单是缺陷可追溯的前提，不因“过时”而丢弃。
- 移动文件后必须重算相对链接；`grep -rn` 检查旧路径是否还有残留。
