# D2 委派与成员分配契约

批次：D2（专题 02 / ADR-0001～0004）。规则来源：[ADR-0001](../adr/0001-separate-account-and-organization-membership.md)、[ADR-0002](../adr/0002-independent-platform-administration.md)、[ADR-0003](../adr/0003-controlled-role-delegation.md)、[ADR-0004](../adr/0004-authoritative-permission-revocation.md)、[专题 02](../archive/2026-11-30/02-AUTHORIZATION-DATA-SCOPE.md)。本文件描述服务端可验证契约，不表示完整 IAM、真实浏览器或 E/G 前端已验收。D1 的权威数据范围与成员视图保持有效。

## 1. 受控目录发布

新增路由：`POST/GET /api/v1/role-delegations`、`DELETE /api/v1/role-delegations/:id`。目录条目仍是 B2 的“来源绑定 + 角色 + 完整组织范围”成对事实，只授予委派资格，不授予角色本身。

- 发布者的权威范围由 `datascope.Resolver` 按 `POST /api/v1/role-delegations` 推导；目标租户、角色作用域、组织及 `inherit` 后的完整子树都必须落在同一范围。空范围不解释成全租户。
- `delegate_binding_id` 必须是当前可信主体在本租户仍有效的绑定；仓储的 `delegationFacts` 再核对来源绑定有效、源范围包含目标完整范围、角色作用域及目标组织有效。组织来源不能发布租户角色目录。
- 列表只返回当前主体自己的有效条目，并按读取动作的范围过滤；撤回按条目的目标范围再次核对操作者范围。目录变更同事务递增 `policy_version` 并写 outbox。
- 平台授权仍走 B2 独立流程；普通目录不能发布平台能力。`superadmin` 名称不产生可发布角色。

## 2. 角色授予与撤回编排

`POST /api/v1/role-bindings`、`DELETE /api/v1/role-bindings/:id` 统一执行：

1. 主体来自已认证 context；缺失主体拒绝。user/role/org 的租户归属仍由 `ValidateBindingRefs` 校验。
2. 按当前动作从权威绑定推导范围。租户角色绑定要求 `TenantWide` 且无组织/继承；组织角色绑定要求目标组织及 `inherit` 覆盖的整棵子树都在范围内。
3. 非租户根操作者必须命中其目录中的同一对 `roleID + 完整范围`；多个目录条目不能把角色与范围交叉组合。租户根操作者本身具有发布目录的权限，不要求第二份同范围的目录副本。
4. 目标必须存在有效的来源成员关系；仓储继续在写事务内绑定具体成员生命周期并拒绝暂停/结束关系。加入组织不自动授权。
5. 给本人授予与给他人授予使用完全相同的动作权限、目录、成员和完整范围校验；目标主体身份不免除任何一项。
6. 撤回同样核对角色作用域、完整范围和目录；租户级绑定只能由租户根操作者撤回。仓储把 `revoked_at`、权威版本与 outbox 同事务提交，成功返回后的新判定使用新状态。

## 3. 角色定义、继承与权限上限

- 角色创建、修改、删除以及角色-权限增删均要求相应路由的 `TenantWide` 管理范围；组织管理员不能修改共享定义、权限集合或继承关系。业务使用某角色不产生维护该角色的能力。
- `parent_id` 必须同租户、同作用域类型且组织归属兼容；拒绝环。组织角色不能继承租户角色，普通角色不能继承独立平台能力。
- 向角色添加权限时，操作者自身必须对该权限的 resource/action 具有当前有效范围；没有的权限不能通过角色定义间接授予。缩权只需租户根管理范围，变更经仓储 UoW 同事务生效。

## 4. 建号与成员分配分开

- `POST /api/v1/users` 不带组织时只需该路由的租户级建号权限。请求带 `org_ids` 时，还必须具有 `POST /api/v1/users/:id/memberships` 的租户级分配范围；组织成员管理权限不满足。
- 新增 `POST /api/v1/users/:id/memberships`（body `org_id`）只建立一个组织关系：保留其他组织关系、角色授权和共享凭据，不隐式恢复暂停成员，不自动授予角色。已有有效关系时幂等返回；已暂停关系返回校验错误。
- `PUT /api/v1/users/:id/orgs`（全量替换）保持为租户级分配动作，按 `/api/v1/users/:id/orgs` 的租户级范围校验；组织管理员不能用它覆盖范围外关系。
- 新动作在写事务内重查用户、目标组织有效性与操作者范围。状态/主成员/版本同事务更新；跨租户源账号或目标组织返回未找到/拒绝，不留下跨租户关联。
- 组织管理员仍可在 D1 的获准范围内查询、暂停、恢复和结束已有成员（见 D1 契约）；这些能力不授予建号、新增成员关系、共享资料或凭据管理。

## 5. 装配与失败语义

- `admin-apiserver` 生产装配必须注入 `RBACAdminService.UseDelegation(scopeResolver, catalogRepo)` 与 `UserService.SetAssignmentScope(scopeResolver, memberRepo)`；未装配的测试替身保留旧行为，生产不得依赖该兼容路径。
- 新增路由必须显式授予对应权限点；未授予即由路由中间件拒绝，不因为已有其他管理权限自动放行。
- 无法读取权威范围、目录或成员事实时返回 503 `STATE_UNAVAILABLE`；主体缺失或范围/目录不满足返回 403 `FORBIDDEN`；范围外单对象按接口语义返回 404，不泄漏存在性。

## 6. 未纳入 D2

正式登录会话经完整 HTTP 管理矩阵、前端/SDK 消费、组织内职务修改、Back-Channel、审计 relay、真实浏览器/外部 IdP、MySQL 业务 profile、Kafka 与部署验收仍属 E/F/G。D2 的真库证据证明委派编排、角色维护约束和建号/分配边界，不冒充完整 IAM 验收。
