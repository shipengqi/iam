# B1 实施准备

日期：2026-11-30。准备基线：`implementation/2026-11-30` / `8ea2299`。状态：准备记录保留；B1 已实施并完成指定验收，见 [B1 证据](evidence/B1-verification-f27860e.md)。

已读取 [交接记录](IMPLEMENTATION-HANDOFF-2026-11-30.md)、[总览](00-OVERVIEW.md)、[分批计划](07-IMPLEMENTATION-PLAN.md)、专题 [02](02-AUTHORIZATION-DATA-SCOPE.md)/[03](03-AUTHENTICATION-CREDENTIAL-LIFECYCLE.md)、[术语](../../../GLOSSARY.md) 及 ADR-0001/0005/0009，并通过 CodeGraph 核对当前实体、账号仓储、成员替换、策略读取和 TOTP 实现。

## 接手状态

- A1、A2 已完成各自指定验收，以交接文件末尾续接记录及证据为准；文档开头部分仍描述历史启动失败。
- 本机已跟踪文件无未提交修改；`.codegraph/`、`.ignore`、`.workbuddy-ai/`、`graft/` 原样保留。
- 本次 SSH 只读复核：PostgreSQL、Redis、RabbitMQ 容器均 healthy，运行列表没有 MySQL。数据库迁移记录、工具版本、业务进程及远端源码摘要尚未在本次准备中重新核对。
- 交接记录中的数据库基线为 iam/iam_verify 各 14 份 PG 迁移，MySQL 尚未启动验收；仓库 PG/MySQL 的最大迁移编号均为 000015。新增迁移按当前最大编号继续，不补造 PG 的 000013。

## 工作范围与源码起点

| 工作项 | 当前代码事实 | B1 应建立的约束 |
|---|---|---|
| 账号状态、凭据代际 | `packages/go/domain/entity.go` 的 User 有 Status、MFAEnabled 和资料 Version，没有 credential_version；admin 的 GormUserRepository.Update 以资料 version 做 CAS，同时写密码和状态 | 独立持久 credential_version；凭据变更与代际同事务提交；资料、成员和角色变更不递增凭据代际；核对 active/suspended 与外部契约映射 |
| 认证器、恢复批次 | WebAuthnCredential 有公钥数据和使用记录，缺少独立撤销状态；`apps/auth-service/internal/mfa/totp.go` 的 SecretStore 生产使用 Redis，Enroll 未确认首码；生成 8 个恢复码，每码实际仅保留 32 位随机强度 | 用户 MFA 要求与认证器状态分开；待确认/启用/撤销分别持久化；TOTP 密钥加密保存；恢复码绑定认证器和批次，仅保存加盐校验值；新批次 10 个、每码至少 128 位、原子单次消费 |
| 成员生命周期 | UserOrg 使用 tenant/user/org 复合主键，仅有 IsPrimary 和 CreatedAt；GormUserRepository.SetOrgs 删除后重建全部关系 | 成员有独立生命周期 ID、状态和组织内资料；暂停/恢复保留同一 ID；移出保留结束历史；重入生成新 ID；保留未变更成员的 ID 和资料 |
| 授权来源、主组织 | RoleBinding 未关联成员生命周期；`apps/auth-service/internal/policysnapshot/source.go` 的 LoadRoleBindings 仅过滤无效角色；主组织标记在 UserOrg 上 | 组织绑定须关联准确来源成员；移出结束关联授权，重入不复活；主组织关联需能区分历史与当前成员，并保持租户内一致性，不产生权限 |

接口修改需同步 GORM/内存实现、种子、SCIM 调用及相关测试。角色作用域分类、完整委派和独立平台身份在 B2；权威版本、outbox、幂等操作记录与一致快照在 B3；完整认证事务及 code/session/token/refresh 接线在 C2/C3。B1 不能以这些后续工作尚未完成为由宣称旧凭据已全面拒绝或权限已即时收回。

## 迁移顺序

1. 核对远端源码与数据库实际基线，保留原始日志；备份到受限目录，在隔离验证库验证可恢复性。
2. 先完成 PG/MySQL 新 schema 与旧数据映射草案，再接线业务写入。检查账号状态、主组织重复/缺失、跨租户关联、孤立角色绑定和旧认证器来源；不能证明来源的记录不自动变成有效授权或已确认认证器。
3. 为旧成员分配生命周期 ID；组织角色绑定仅在来源可证明时映射到对应成员。保留迁移映射和异常统计，避免按同一 user/org 为历史绑定接上新生命周期。
4. 明确旧 Redis TOTP 的安全处理和旧恢复码作废方案，不能把旧 MFAEnabled 直接迁移为认证完成。旧认证器确认不足时需重新确认，旧 32 位恢复码换新批次。加密密钥配置和数据不进入仓库。
5. 分别演练 PG/MySQL 的旧库升级、新库初始化、失败恢复及再次执行。MySQL 的 DDL 恢复不能套用 PG 同事务迁移假设；记录每步实际 schema 和版本状态。
6. 验证库通过后，再分别更新 iam、iam_verify 并核对版本与数据映射。安全状态已有新写入后，回退应使用已验证的恢复路径，不能通过删除代际/生命周期字段让旧认证或旧授权重新有效。

## B1 最低验收门禁

| 场景 | 要保留的结果证据 |
|---|---|
| 改密/凭据重置成功及提交失败 | 数据与 credential_version 同提交；失败没有半状态；资料修改不递增凭据代际 |
| A/B 多组织用户暂停 A、恢复 A | 同一 A 成员 ID 保留；A 来源权限停止，恢复仅保留仍有效授权；B 和共享账号不受影响 |
| 移出 A 后重新加入 | 历史 A 成员与授权结束，新 ID 无旧授权；独立租户绑定保留 |
| SetOrgs 重复提交及仅修改主组织 | 未变化成员的 ID/资料不重建；历史记录不被当作当前成员；主组织不改变授权 |
| 认证器确认、撤销和恢复批次替换 | 待确认不能作为可用因子，已撤销不能恢复；校验值持久化、并发仅消费一次，旧批次拒绝；普通全局下线保留未使用备份码 |
| PG/MySQL 实际迁移 | 两库分别记录旧数据升级、约束、回填、失败恢复和再次执行证据；GORM AutoMigrate 或仅 PG 通过不能代替双库 SQL 验收 |
| 受影响的 A1/A2 装配 | 新模型下正式构建、预热/冷加载及租户准入无回归 |

成员授权的模型验收需检查真实权威读取；跨副本旧快照的即时收回由 B3/D 继续验收。旧凭据缺少代际/保证时必须重新认证，贯穿所有认证入口的拒绝证据在 C2/C3 完成；在此之前 B1 不标记完整认证或授权链路通过。

第一条实施动作：核对并备份实际数据库，形成 PG/MySQL schema、旧数据回填和恢复脚本，再实现持久模型及相关仓储接口。遵循已有 ADR 和用户授权的默认规则，无需重新逐项确认。
