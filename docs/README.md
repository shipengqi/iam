# docs 目录索引

本目录按“文档回答什么问题”分层，不按日期。每份文档该写什么、状态该记在哪，见 [../AGENTS.md](../AGENTS.md)。维护日期：2026-12-16。

## 读什么

| 位置 | 回答的问题 | 什么时候读 |
|---|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | 系统应该是什么样、为什么这样分工；§15 是唯一交付状态看板 | 判断“应该是什么样” |
| [adr/](adr/0001-separate-account-and-organization-membership.md) | 为什么必须这样、否掉了什么；ADR-0001～0015 | 改领域或安全规则前 |
| [contracts/](contracts/README.md) | 已经实现并验收的接口事实：OIDC、认证、撤销、联邦、数据范围、委派、管理端、登出、事件、部署、权限点、品牌 | 改协议、接入 RP/SDK、改管理端行为 |
| [TODO.md](TODO.md) | 还差什么：代码缺口、外部验收、候选能力、明确不做 | 规划下一轮工作前 |
| [runbooks/remote-dev-env.md](runbooks/remote-dev-env.md) | 远端 ECS 环境怎么连、工具链、服务、部署与实测记录 | 连接、部署或恢复环境 |
| [runbooks/email-delivery-acceptance.md](runbooks/email-delivery-acceptance.md) | 邮件链路怎么算验收通过：SPF/DKIM/DMARC、注册/找回、退信与配额告警 | 验收邮件链路时 |
| [reviews/2026-12-29/iam-code-review.md](reviews/2026-12-29/iam-code-review.md) | 本轮 IAM 潜在缺陷与性能风险的时点评审 | 本轮排查与修复时；现状仍以代码、契约和 §15 为准 |
| [GLOSSARY.md](../GLOSSARY.md) | 领域术语：租户、组织、成员、凭据代际、权威状态等 | 看到不熟悉的领域词时 |
| [../AGENTS.md](../AGENTS.md) | 仓库目录、代码依赖、文档分层、状态与记录规则 | 开工前 |

## 配置生效 e2e 分层

「管理台配置 → 托管页生效」由三层覆盖，按成本从低到高：

| 层 | 命令 | 覆盖 | 是否进 CI |
|---|---|---|---|
| L1 契约 | `make test-e2e-cross-app` | 两端共享假后端；管理台真实点击保存/发布，托管页断言渲染；品牌草稿不可见 | 是 |
| L2 真库 | `make test-e2e-config` | admin 真写策略/品牌草稿/发布 → auth-service 公开端点读；policy_version 对账、fail-closed、草稿元数据不泄漏 | 是（需先应用 migrations） |
| L3 全栈 | `make test-e2e-full` | 真实 PG/Redis + 两个 Go 服务 + 真实 OIDC 登录 + 浏览器闭环；含第三方应用接入链路 | 否，手动 |

L2 通过 `scripts/e2e-config.sh` 把两个 Go 测试用同一个 `E2E_CONFIG_TENANT` 串成链路；L1 的共享状态在 `apps/console-web/e2e-cross-app/shared-backend.ts`，公开投影与 `auth-service/internal/handler/public_router.go` 对齐。L3 每次运行会重建独立的 `iam_e2e` 数据库（不碰开发库），用 `configs/seed.e2e.json` 预置独立租户，明文密码仅限本地开发。任何一层出现「需要 sleep 等待生效」都视为缺陷：配置靠版本对账即时可见，品牌发布后公开端点无缓存。

L3 同时覆盖**第三方接入**：`apps/demo-rp` 是一个独立源（4184）的最小应用，只用 `@iam/sdk-js` 的公开 API（`hostedLoginURL()` / `completeHostedLogin()`）接托管登录页；`apps/console-web/e2e-full-stack/demo-rp.spec.ts` 断言整条授权码流——跳转落在 4183、握手带齐 PKCE 且 verifier 不出本域、回调 code 被消费、token 由 auth-service 签发、userinfo 能读到自己的 subject。它是「外部应用能否接进来」的唯一真实证据：不依赖 console-web 的任何私有拼装逻辑。

## 维护约定

- 顶层只放“现在要照它做事”的文件；新增一轮文档先建 `reviews/<日期>/`，不平铺到顶层。
- **状态只写一处**：能力是否已实现/已验收只记 [ARCHITECTURE.md §15](ARCHITECTURE.md#15-当前交付状态2026-12-11)；ADR 只写决策，契约只写已承诺事实，TODO 只写未完成项。细则见 [../AGENTS.md](../AGENTS.md) §5。
- `reviews/` 只保留当前轮。轮次结束后先把有价值的事实并入 §15、TODO、contracts、ADR，再删除原目录；需要追溯原文查 git 历史，**不建 `docs/archive/`**。
- `runbooks/` 放可执行流程：环境手册可长期保留；一次性验收清单在结论回写后删除。
- 已验收且后续仍要照着实现的接口契约移入 `contracts/`，不随轮次删除。
- 删除或移动文档后运行 `make check-docs`：检查相对链接、失效路径和过期引用；再 `git diff --check`。
