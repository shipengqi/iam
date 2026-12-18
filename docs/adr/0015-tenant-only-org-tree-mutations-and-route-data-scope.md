---
status: accepted
date: 2026-12-18
decision_source: user-confirmed-2026-12-18
---

# 组织树写操作限定租户级与管理路由数据范围声明

管理面此前只由路由前置中间件按路径参数或 `X-Org-ID` 执行动作权限判定，资源是否允许组织级范围则由各服务自行调用 `datascope` 决定。组织管理员持有权限码并携带 `X-Org-ID` 时，未显式校验 `TenantWide` 的租户级入口仍会被放行；同时组织树移动会改变跨组织权限继承路径，不能作为单个组织的局部管理动作。我们决定将组织树结构写操作限定为租户级，并在 `admincontract` 为每条管理路由显式声明数据范围维度，由统一入口强制执行。

## 已确认规则

- **路由数据范围声明**：`admincontract.Routes` 中每条管理路由必须显式声明数据范围维度，三选一：`PlatformOnly`（平台管理域独立授权）、`TenantOnly`（必须具备目标租户的 `TenantWide` 权威范围）、`OrgScoped`（按获准组织数据范围过滤或在事务内复核完整目标范围）。缺省声明在声明校验期与运行期均 fail-closed 拒绝。
- **统一强制与拒绝语义**：管理面入口在路由进入业务处理前按声明强制执行。`TenantOnly` 路由遇到组织级范围（即使调用方携带 `X-Org-ID` 且持有对应权限码）一律返回 `403 FORBIDDEN`，包括 `GET /api/v1/permissions` 等无组织归属列的租户定义查询，不再以空列表特例替代拒绝。主体缺失返回 `403`，权威策略状态不可读返回 `503 STATE_UNAVAILABLE`。
- **平台授权跨租户投影**：经 `auth-service` 权威确认的独立平台授权（[ADR-0002](0002-independent-platform-administration.md)）在获准目标租户上等价于该次请求的 `TenantWide` 范围，不由客户端请求头声明，也不要求在目标业务租户存在普通角色绑定。
- **组织树写操作仅租户级**：组织的创建（`createOrg`）、移动（`moveOrg`）与删除（`deleteOrg`）统一要求租户级范围（`TenantWide`）。组织管理员在获准组织数据范围内只执行组织读取（含按范围过滤的子树查询）、成员视图与生命周期管理、组织 MFA 策略配置及受控角色委派（[ADR-0001](0001-separate-account-and-organization-membership.md)、[ADR-0003](0003-controlled-role-delegation.md)）。
- **查询过滤与事务内复核**：`OrgScoped` 列表与子树查询必须在分页前下推权威数据范围，空范围绝不解释为全租户。单次请求内可复用同一策略视图快照以消除重复读表，但写事务内的权威复核（如成员状态转换、成员分配、角色权限集更新）必须重读当前事务视图，满足 [ADR-0004](0004-authoritative-permission-revocation.md) 即时撤权边界。
- **成员视图认证安全字段收口**：遵循 [ADR-0001](0001-separate-account-and-organization-membership.md) 与 [D1 契约](../contracts/D1-DATA-SCOPE-CONTRACT.md)，`locked_until`、`email_verified_at` 与 `last_login_at` 仅在 `TenantWide` 视图返回，组织级成员查询省略这些字段。

## 取舍与后果

另一种方案是允许组织管理员在自己获准的完整子树内创建或移动子组织，减少租户级管理员介入；但组织路径变化会直接影响子组织继承、互斥角色与委派范围，容易让局部组织动作波及其他分支。将组织树结构变更收归租户级使权限继承边界稳定，代价是组织管理员需要通过租户级流程调整组织树结构。

在入口统一强制 `TenantOnly` 并将 `GET /api/v1/permissions` 由空数组改为 `403`，会让此前依赖空数组的组织级调用方收到明确拒绝；这是有意收口——权限定义属于租户级共享对象，拒绝语义应与写入口保持一致。

术语见 [GLOSSARY](../../GLOSSARY.md)，相关决策见 [ADR-0001](0001-separate-account-and-organization-membership.md)、[ADR-0002](0002-independent-platform-administration.md)、[ADR-0003](0003-controlled-role-delegation.md)、[ADR-0004](0004-authoritative-permission-revocation.md)。
