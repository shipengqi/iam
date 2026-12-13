# D1 数据范围与成员视图契约

批次：D1（P0-02、P0-03、N13、N14、N15 的指定边界）。规则来源：[ADR-0001](../adr/0001-separate-account-and-organization-membership.md)、[ADR-0004](../adr/0004-authoritative-permission-revocation.md)。本文件描述服务端可验证契约，不表示 D2 委派、E/G 完整 UI 或真实浏览器已验收。

## 1. 权威数据范围

`apps/admin-apiserver/internal/datascope.Resolver` 是成员数据范围的唯一推导点：

- 主体只从已认证 request context 读取；缺失即 403，不读取 `X-User-ID` 等请求头。
- 租户只从已认证 context 读取；目标租户与身份域不同且无平台授权时范围为空，不把身份域绑定当作目标域授权。
- 读取当前有效的角色绑定（`membership.EffectiveBindings`）、角色、角色权限和权限点。暂停或结束的成员来源、撤销/过期绑定、被删除角色均不进入范围。
- 权限匹配与策略引擎共用 `rbac.MatchResource` / `rbac.MatchAction`（Casbin `keyMatch2`）；角色继承只跟随作用域兼容的父角色并拒绝环。
- `deny` 策略与互斥角色（`role_exclusions`）按作用域生效，与 `rbac.Enforcer.CheckInOrg` 对同一坐标的结论一致：只拒绝该角色在该作用域内生效的授权，兄弟组织上的 `deny` 或互斥对不抹掉其它组织的范围；同一作用域内命中互斥对时该作用域不产生任何范围。租户作用域成立但某个组织被拒绝时，`TenantWide` 降级为该组织之外的显式组织集合，因为 `TenantWide` 无法表达“除某组织外”。
- 租户级有效绑定产生 `TenantWide`；组织绑定按完整组织路径产生自身及获准子树，缺物化路径不推断继承。空范围永不解释成全租户。

范围按“资源 + 动作”分别推导。成员查询权限不能借给角色查询、成员状态修改或凭据管理动作；每个入口在推导时使用自己的 `c.FullPath()` 与 HTTP 方法。

## 2. 目标解析与请求属性

- `requestOrgID` 先取路径中的真实目标（`:org_id` 或 `/api/v1/orgs/:id`），只有路径不含目标时才把 `X-Org-ID` 当作范围选择头。头不能覆盖路径身份，也不能扩大仓储范围。
- `X-Resource-Owner` 不再写入 `resource.owner_id`。`resource.*` 只由服务端从路由目标推导：用户详情类路由取路径 `:id`；其他资源由所属后端提供事实时再填充。客户端声明保留为 `request.owner_claim`，只是普通请求属性。
- `X-Tenant-ID` 仍是目标租户候选；普通身份选择其他租户由 auth-service 拒绝，平台身份经独立授权后保留身份域和目标域两个事实。

## 3. 成员仓储与响应

`MemberRepository` 把 `datascope.Scope` 作为必需参数，不提供“无范围”查询：

- 列表、总数、导出使用同一个组织范围、同一个 `ended_at IS NULL` 条件；多组织用户按 `users.id` 去重，分页和总数一致。
- 暂停成员仍出现在获准范围的列表/详情/总数中；已结束成员不出现。主组织在范围外时隐藏，不替换成当前查看组织，也不返回范围外组织数量。
- 单对象读取范围外目标返回 404，不泄漏存在性；越权组织选择器返回 not found。
- `GET /api/v1/users`、`GET /api/v1/users/export`、`GET /api/v1/orgs/:id/users`、`GET /api/v1/orgs/:id/users/export` 返回显式 `MemberView`。

`MemberView` 默认字段：`id`、`username`、`display_name`、`avatar_url`、`phone`、`email`、`account_status`、获准范围内的 `memberships`（`org_id`/`status`/`title`/`joined_at`/`is_primary`）以及范围内的真实 `primary_org_id`。完整手机号、邮箱在获准范围内返回，不额外要求联系方式权限。

不随普通成员查询返回：`mfa_enabled`、`mfa_required`、密码哈希、TOTP/恢复码、凭据代际、语言/地区/时区/账号类型、租户级角色、范围外关系、全局认证安全信息。新增 `domain.User` 字段不会自动进入视图。

`last_login_at` 是唯一收窄的例外：仅当成员查询的范围为 `TenantWide`（租户级管理视图）时，`MemberView.last_login_at` 返回服务端记录的认证完成时刻；组织级范围一律不返回。该字段由认证完成链路单独写入，管理端资料编辑不覆盖它，写入失败不影响认证结果。

仅当操作者对 `/api/v1/role-bindings` 具备当前有效的查询权限时，`MemberView.roles` 才返回其获准组织范围内的目标角色；否则省略该字段。查看联系方式不授予改绑登录标识或修改共享凭据的能力。

## 4. 事务内复核

`PATCH /api/v1/orgs/:id/users/:membership_id/status` 使用 `membership.Store.TransitionByIDScoped`：

- 成员所属用户由权威成员行读取，不接收浏览器提供的 owner/userID。
- 成员行加行锁后再次检查其组织是否仍在权威数据范围内；组织移动或授权撤销与本请求并发时不扩大授权。
- 暂停保留成员关系和授权记录但停止生效；恢复只让仍有效授权重新生效；结束仅终止本次成员生命周期并撤销其来源授予，不删除共享账号或其他组织关系。
- 范围外返回 404，非法状态返回 400；不把权威状态不可确认误报为 401。

## 5. 未纳入 D1

角色委派目录、建号/成员分配及组织管理员可执行的成员动作编排属 D2；正式登录会话经完整 HTTP 管理矩阵、前端消费、Back-Channel 与部署属 E/G；跨服务审计和可靠投递属 F。D1 的真库证据证明范围推导、字段投影和事务复核，不冒充完整 IAM 验收。
