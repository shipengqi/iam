# archive/design/ — 已落地设计稿（只读）

这些是模块落地时的设计依据（deep module 的 interface、seam、删除测试、任务分解），**不是当前实现说明**。2026-12-03～04 从 `docs/design/` 归档至此；每份文件头都加了过时横幅。

| 文件 | 覆盖模块 | 结局 |
|---|---|---|
| [tenant-admission-design.md](tenant-admission-design.md) | 租户准入深模块（round2）：`TenantAdmission.Admit` 唯一 seam、地域 fail-closed、版本对账 | 已被下一份部分取代 |
| [tenant-admission-seam-design.md](tenant-admission-seam-design.md) | 准入 seam 去可选化（round3）：删 `ConfigReader`、装配期 panic、pv 单一来源 | 已落地 |
| [security-modules-design.md](security-modules-design.md) | 一次性凭据（C2）四态消费、主体凭据作废（C3）、恢复码 TTL | 已落地 |
| [needs-mfa-design.md](needs-mfa-design.md) | 登录阶段强制 MFA：`NEEDS_MFA` + `mfa_token`、`mfachallenge` 原子消费 | 已落地，部分流程描述被后续实现取代 |
| [session-issuance-design.md](session-issuance-design.md) | 会话签发 `sessionissue`：准入 + Cookie 签发 | 已落地 |
| [frontend-data-modules-design.md](frontend-data-modules-design.md) | 前端数据模块 C4/C5/C6：`IamProvider`/`useAuth`、写事务、错误码 | 已落地 |
| [account-recovery-design.md](account-recovery-design.md) | 账号恢复与邮箱验证：深模块、purpose 令牌、防枚举、登录拦截、租户策略 | P0/P1/P2 均已落地，2026-12-04 归档 |

## 注意

- 文中出现的 `docs/HANDOFF.md`、`docs/xxx-design.md` 等路径写于 2026-11-29，当时这些文件都在 `docs/` 顶层。旧交接在 [../2026-11-29/HANDOFF.md](../2026-11-29/HANDOFF.md)。
- 文中“任务清单”表格（`| 序号 | 文件 | 操作 |`）是当时的实施计划，均已落地，不要当待办执行。当前待办见 [../../TODO.md](../../TODO.md)。
