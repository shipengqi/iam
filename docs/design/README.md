# design/ — 已落地模块的设计稿

这些是模块落地时的设计依据（deep module 的 interface、seam、删除测试、任务分解），不是当前实现说明。读它们判断“为什么这样设计”，判断“现在是什么样”请看代码和 [ARCHITECTURE.md](../ARCHITECTURE.md)。

| 文件 | 覆盖模块 | 落地形态 |
|---|---|---|
| [tenant-admission-design.md](tenant-admission-design.md) | 租户准入深模块（round2）：`TenantAdmission.Admit` 唯一 seam、地域 fail-closed、版本对账 | 已被下一份部分取代 |
| [tenant-admission-seam-design.md](tenant-admission-seam-design.md) | 准入 seam 去可选化（round3）：删 `ConfigReader`、装配期 panic、pv 单一来源 | 现行形态 |
| [security-modules-design.md](security-modules-design.md) | 一次性凭据（C2）四态消费、主体凭据作废（C3）、恢复码 TTL | 已落地 |
| [needs-mfa-design.md](needs-mfa-design.md) | 登录阶段强制 MFA：`NEEDS_MFA` + `mfa_token`、`mfachallenge` 原子消费 | 已落地 |
| [session-issuance-design.md](session-issuance-design.md) | 会话签发 `sessionissue`：准入 + Cookie 签发 | 已落地 |
| [frontend-data-modules-design.md](frontend-data-modules-design.md) | 前端数据模块 C4/C5/C6：`IamProvider`/`useAuth`、写事务、错误码 | 已落地 |
| [console-web-design.html](console-web-design.html) | console-web 管理台视觉与信息架构稿（Apple 风格，11 页） | 已落地 |

## 注意

- 文中出现的 `docs/HANDOFF.md`、`docs/xxx-design.md` 等路径写于 2026-11-29，当时这些文件都在 `docs/` 顶层。现在旧交接在 [../archive/2026-11-29/HANDOFF.md](../archive/2026-11-29/HANDOFF.md)，设计稿在本目录。
- 文中“任务清单”表格（`| 序号 | 文件 | 操作 |`）是当时的实施计划，均已落地，不要当待办执行。11-30 轮的分批计划也已全部验收并归档在 [../archive/2026-11-30/07-IMPLEMENTATION-PLAN.md](../archive/2026-11-30/07-IMPLEMENTATION-PLAN.md)，当前没有待执行批次。
