---
status: accepted
date: 2026-12-05
decision_source: delegated-industry-defaults
---

# 组到角色的绑定与租户级授权边界

SCIM 组需要承载角色以便按团队批量授权，但组是身份目录对象，角色绑定是授权事实；两者不能共用一张表。本决策把「组 → 角色」存到独立表 `group_role_bindings`，授权快照加载时把组成员展开为 user subject 再交给既有 RBAC，不把组变成 Casbin 主体链。

- **独立存储**：`group_role_bindings` 与 `role_bindings` 分离；后者的 `EffectiveBindings` 继续只处理「用户直绑 + 租户/组织成员资格」不变式，不引入 `group_id` 列，避免把目录关系污染到绑定查询。
- **快照展开**：唯一展开逻辑在 `groupgrant` Module 的 `Expander`（纯逻辑）与 `Reader`（唯一存储 Adapter）；`policysnapshot.GormSource` 合并用户直绑与组来源绑定。展开失败（含环、深度超限、存储错误）使整次快照加载失败，沿用旧快照放行的行为禁止出现。
- **只支持 tenant 级**：本批绑定 `org_id` 为空、`inherit = false`，即组权限在该租户所有组织内生效。组织级组绑定涉及继承与组织树的语义组合，需另立 ADR，不在本批实现。
- **写入事务**：绑定新增/撤销与 SCIM 组写路径均在同一 `uow.Change` 内提交数据、`policy_version` 与 outbox；撤销是软撤销且幂等，重复撤销不跳版本。组删除时同事务软撤销其绑定，避免组重建后旧权限复活。
- **一致性上限**：成员移除、组绑定撤销通过版本递增驱动快照重载，达到秒级最终一致；不承诺 Redis 提示实时生效。直接绑定与组来源绑定在快照层按 subject/role/org/inherit/expiry 去重，同一权限只生成一条 Casbin 规则。
- **环与深度**：写时阻断直接/间接组环，展开时再次检测并设深度上限 10；超限返回错误而非截断，防止大租户误配造成静默丢权限或无限递归。

代价是快照加载需要展开全量组图，且多一次数据库读；换取的是 RBAC 层零改动、组织/过期/来源语义不散落，以及组身份变化沿用 ADR-0004 的权威版本收回路径。后续若出现性能瓶颈，允许的缓存仍受版本对账约束，不得引入绕过版本判定的长期授权缓存。
