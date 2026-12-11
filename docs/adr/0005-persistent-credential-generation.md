---
status: accepted
date: 2026-11-30
decision_source: user-confirmed-2026-11-30
---

# 使用持久凭据代际作废全局认证

现有 Redis 撤销标记保留 1 小时，Refresh Token 可存活 7 天，旧认证还存在同秒时间比较和授权码兑换后被当作新认证的路径。我们决定在账号权威数据库记录中维护独立 credential_version，让原认证及其 SSO、授权码、Access/Refresh Token 关联同一代际，后续使用时检查该代际仍有效。

## 已确认规则

- 凭据代际持久保存于身份所属域的账号权威记录，不随 Redis marker 过期、会话索引消失或服务重启丢失。平台账号检查其平台身份域版本，不检查操作目标业务租户中的用户版本。
- 改密、全局下线等全局认证作废动作递增代际；账号凭据发生变更时，变更数据与代际在同一次数据库事务中提交。默认退出当前会话、Refresh family 或单 Token 撤销不扩大为账号代际递增，范围见 ADR-0006。
- 认证证据记录所验证凭据对应的代际。授权码兑换和 Refresh 轮换沿用原认证代际，先确认有效，再签发；旧认证不能仅通过读取当前版本升级为新认证。
- 代际不匹配时拒绝旧认证或后续签发；无法确认权威状态时返回 503，不把状态缺失当作未撤销。
- credential_version 与资料乐观锁、角色/组织策略版本分别管理。组织成员暂停/移出、角色撤销及姓名头像修改不因此全局作废登录；组织权限按 ADR-0004 收回。

## 取舍与后果

将 marker TTL 延长到所有凭据最长寿命以上，改动较小，但仍依赖临时状态保留、配置变化和签发时间比较。持久代际需要迁移账号状态并贯穿各认证入口，能明确覆盖长期撤销和原认证派生凭据的有效性。

验证密码等认证证据与读取代际需使用一致的身份事实，避免旧密码验证后发生改密，再读取新版本为旧认证签发。服务恢复、索引清理和并发签发均须验证；Redis marker 可作为加速或清理辅助，不再是全局撤销的唯一依据。

会话、单个 Token、Refresh family、刷新恢复及统一认证上下文已确认，见 [ADR-0006](0006-explicit-revocation-scopes.md)、[ADR-0007](0007-refresh-commit-and-result-recovery.md)、[ADR-0008](0008-unified-authentication-context.md)。版本号不能代替认证方法与当前策略检查；MFA 组合和生命周期已确认，见 [ADR-0009](0009-mfa-authenticator-and-recovery-lifecycle.md)。问题和验收见 [C2](../contracts/C2-AUTH-CONTRACT.md) 与 [C3](../contracts/C3-REVOCATION-REFRESH-CONTRACT.md) 契约。
