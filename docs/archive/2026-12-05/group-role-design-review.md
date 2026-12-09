# B3 设计评审：Group → Role 授权（R-08）

> **归档（2026-12-09）**：B3a～B3d 已完成，以下内容只读；真库用例仍待 DB 环境补跑，当前待办见 [TODO.md](../../TODO.md)，现行设计见 [ARCHITECTURE.md](../../ARCHITECTURE.md)。
>
> 评审日期：2026-12-05
> 范围：`role_bindings` / `scim_groups` 数据模型、`policysnapshot.GormSource`、`rbac.Enforcer`、SCIM Group 写路径、`admincontract` 写意图、[ADR-0004](../../adr/0004-authoritative-permission-revocation.md)。
> 口径：以代码为准；本文先做设计评审与定案，再按 §6 分阶段实现（进度见 §7/§8）。对应总报告 [design-review.md](../../reviews/2026-12-05/design-review.md) §3 R-08。

## 1. 结论（先定方案）

1. **采用独立表 `group_role_bindings` + 快照展开为 user subject**。不修改 `role_bindings`（不追加 `group_id`、不新增 `source_type` 分支）：现有 `EffectiveBindings` 的 tenant/membership 不变式是权限收回正确性的核心，不让组授权污染它。
2. **不把组做成 Casbin 的 `g(user → group → role)` 链**。`rbac` 的 `RoleBinding.Subject` 继续只表示用户 ID，组展开在 `policysnapshot` 之外的深 Module 内完成；`rbac.Enforcer` 零改动，组织作用域、`expires_at`、版本对账语义保持唯一真相源。
3. **三个前置缺陷必须先修**，否则组一旦参与授权就会违反 ADR-0004（见 §2）。前置修复与组绑定实现分为 B3a → B3d 四个可独立验收的子阶段。
4. **B3 范围只做 tenant 级组绑定**：组是租户级 SCIM 资源，没有组织维度；组绑定不得带 `org_id` / `inherit`。组织维度授权继续走 user 绑定。若将来需要 org-scoped group binding，另立 ADR 解决「组成员与绑定组织的关系」。
5. B3 只交付后端与契约；console-web 当前没有组管理界面，UI 单列需求。

## 2. 现状证据与前置缺陷

| 事实 | 证据 | 对组授权的影响 |
| --- | --- | --- |
| `role_bindings.user_id NOT NULL`，唯一索引 `(tenant_id, org_id, user_id, role_id)`；此后叠加 `source_type` / `membership_id` / 软撤销 | `migrations/postgres/000001_init.up.sql:96-106`；`000016/000017`；`domain/entity.go:130-142` | 加 `group_id` 会让唯一索引 NULL 语义、tenant/membership 互斥检查复杂化；`membership.EffectiveBindings` 必须扩充分支 |
| `EffectiveBindings` 对 tenant 绑定要求 `source_type='tenant' AND membership_id IS NULL AND NOT inherit`，对组织绑定要求有效 `user_orgs` | `packages/go/platform/membership/store.go:328-337` | 组绑定无法自然表达「成员在哪个组织」，硬塞会破坏既有不变式 |
| `LoadRoleBindings` 只把 `UserID` 映射为 `Subject` | `apps/auth-service/internal/policysnapshot/source.go:99-138` | 快照层需要一个展开 seam，而不是改 rbac |
| SCIM 组支持嵌套（`member_type = User|Group`），但只禁止自引用 | `apps/admin-apiserver/internal/scim/groups.go:59-81`；`000005_scim_standard.up.sql:16-24` | A→B→A 间接环会让展开无限递归；必须有环检测与深度上限 |
| `RemoveMembers(ctx, memberID)` 只按 `member_id` 删除，**没有 groupID** | `scim_repository.go:252-258`；`groups.go:322-340` | PATCH 从 A 组移除成员会连带删掉 B 组的同一成员；组参与授权后变成错误撤权 |
| SCIM 组/成员写路径**不走 `uow.Change`**，不递增 `policy_version`，不写 outbox；只有 SCIM 自身 `version` 自增 | `scim_repository.go:63-77,128-176,206-258`；对比 `rbac_admin_repository.go:231-325` | 组成员变化后 auth 侧版本对账发现不了变更，已移出成员仍可放行，直接违反 ADR-0004 |
| `admincontract` 无组绑定意图/路由，console-web 无组管理 UI | `admincontract/intents.go:6-52`；前端检索零命中 | 管理面需要新意图与路由；本批不做 UI |
| 最新迁移为 000027 | `migrations/postgres`、`migrations/mysql` | 新迁移编号 000028，双库都要写并登记迁移声明 |

## 3. 方案对比

| 方案 | 不变式影响 | 展开位置 | 即时撤销 | 改动面 | 判断 |
| --- | --- | --- | --- | --- | --- |
| A. `role_bindings` 加可空 `group_id`，与 `user_id` 互斥 | 大：唯一索引 NULL 语义、`source_type`、`membership_id` 都要扩充分支，历史数据口径变化 | 快照 SQL 内联 JOIN | 可复用现有 uow | 中（但语义风险高） | 否决 |
| **B. 独立 `group_role_bindings` + 快照展开成 user binding** | **小：既有表与 `EffectiveBindings` 完全不动** | **独立深 Module，输出 `[]rbac.RoleBinding`** | **新写路径统一走 uow；SCIM 前置修复** | 中（新表 + 新 Module + 新路由） | **采用** |
| C. Casbin `g(user → group → role)` 链 | 中：subject 语义变成多类型，`AllRolesForSubject` / 组织作用域 / 过期绑定需另做过滤 | rbac 内部 | 依赖快照重载 | 小到中，但语义分散 | 否决 |

## 4. 详细设计（方案 B）

### 4.1 Module 与 seam

新 Module `packages/go/platform/groupgrant`（暂名，实现时以最终包路径为准）：

- **Interface — 存储**：`Store.ListActiveBindings(ctx, tenantID) ([]Binding, error)`；`MemberSource.LoadAll(ctx, tenantID) (MembershipGraph, error)`（组→成员边，含 `User`/`Group` 两类）。
- **Interface — 展开**：`Expander.Expand(ctx, tenantID, graph, bindings) ([]rbac.RoleBinding, error)`；输入只有图与绑定，输出只有标准 `rbac.RoleBinding`。
- **Implementation**：环检测、深度上限、去重、活跃用户过滤、错误语义全部在该 Module 内，调用方看不到细节。
- **Adapter**：`policysnapshot.GormSource.LoadRoleBindings` 合并两部分——现有 user 绑定 + `groupgrant.Expand` 的输出；`rbac.Enforcer` 不改一行。
- **写侧 Adapter**：admin-apiserver 的 `GroupGrantService` 拥有校验与 uow 编排；SCIM Router 在组成员变化时调用同一个 Module 的写接口，不在 handler 里散落版本逻辑。

### 4.2 数据模型（迁移 000028，PostgreSQL + MySQL）

```sql
group_role_bindings (
  id VARCHAR(36) PK,
  tenant_id VARCHAR(36) NOT NULL,
  group_id VARCHAR(36) NOT NULL REFERENCES scim_groups(id),
  role_id VARCHAR(36) NOT NULL REFERENCES roles(id),
  org_id VARCHAR(36),             -- B3 恒为 NULL，留字段避免将来改表
  inherit BOOLEAN NOT NULL DEFAULT false,  -- B3 恒为 false
  revoked_at TIMESTAMPTZ, expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
)
```

- 当前有效绑定唯一性：`(tenant_id, group_id, role_id)` 且 `revoked_at IS NULL`。PostgreSQL 用 partial unique index；MySQL 无 partial index，需用 generated column（如当前/撤回状态键）参与唯一索引，双库分别验证约束行为，不能假设等价。
- 撤销走软撤销 `revoked_at`（与 `role_bindings` 对称），不物理删除；`down.sql` 直接删表。
- 写校验：group 未删除且同租户；role 同租户且为 tenant scope（`org_id=''`、`inherit=false`）；禁止 `superadmin`。
- 迁移须登记到 `migrate` 声明契约（与 000026/000027 同样处理）。

### 4.3 展开规则

- 从绑定指定的 `group_id` 出发遍历 `scim_group_members`：`User` 成员产出 `(subject=userID, role=roleCode)`，`Group` 成员递归下钻。
- `visited` 集合按 groupID 去重并阻断环；最大深度 10，超限返回错误使整次快照加载失败（fail-closed，不静默截断成部分权限）。
- 输出去重键 `(subject, role, orgID, inherit, expiresAt)`；`expires_at` 已过期或 `revoked_at != NULL` 的绑定不产出。
- 只产出 `users.status = active` 的成员（与 credential gate 的用户停用语义一致）。
- 组绑定恒为 tenant 级：`OrgID=""`、`Inherit=false`；组织继承逻辑完全交给现有 `bindingApplies`。
- **来源追溯不进 `rbac.RoleBinding`**：管理端若需展示「权限来自哪个组」，由 `GroupGrantService` 提供独立的 effective-grants 查询；不为了展示字段而加宽 Enforcer 接口。

### 4.4 即时撤销（ADR-0004 硬约束）

以下写操作必须把数据变更、`policy_version` 递增、outbox 放入**同一次事务**（`uow.Change`）：

1. 组角色绑定新增/撤销；
2. 组成员 `add` / `remove` / `replace`；
3. 组删除（连带清理成员与绑定引用）；
4. 用户停用/删除、角色权限变更——已有 uow 路径，需验证对展开结果同样生效。

配套修复：

- `RemoveMembers` 签名改为 `(ctx, groupID, memberID)`，SCIM PATCH 只允许删当前组成员；内存与 Gorm 两个 Implementation 同步。
- SCIM 组写路径纳入 uow 时保留 `version` CAS 与 `If-Match` 语义；版本冲突返回 409，不 bump `policy_version`。
- 撤销成功返回后，下一次 auth 判定必须通过主库版本对账发现新版本；新快照加载失败返回 503，**不得沿用旧快照放行**。

### 4.5 管理面契约

- `admincontract` 增加 `GROUP_BINDING_ADD`、`GROUP_BINDING_REMOVE`、`GROUP_BINDING_LIST` 意图与对应路由（写意图必须绑定路由 ID；按 §C9 的 owner 规则由契约生成，不手写 switch）。
- 路由建议：`POST /api/v1/group-bindings`、`DELETE /api/v1/group-bindings/:id`、`GET /api/v1/group-bindings?group_id=`、`GET /api/v1/groups`（供选择器）。
- 权限沿用既有 `console:admin` 通配，无需新增 seed 条目；SCIM token 路径仍由 SCIM 鉴权负责。
- 操作审计沿用 `uow.Record`，`affected` 至少含 `groupID` 与 `roleID`。

### 4.6 验收标准

- **单元**：展开器覆盖嵌套组、环（直接/间接）、深度上限、重复成员、停用用户、过期绑定、跨租户组 ID。
- **集成（真库）**：SCIM 推入组 + 成员 → 绑定角色 → `CheckInOrg` 放行；PATCH 移除成员 → 下一次判定拒绝；组删除 → 拒绝；从 A 组移除用户不影响 B 组；撤销用户直接绑定不影响组来源权限（ADR-0004 的来源隔离）；版本对账失败返回 503。
- **契约**：`migrate` 声明、`admincontract` 生成物一致；PostgreSQL 与 MySQL 双库跑通唯一约束与 down 迁移。
- **命令**：8 个 Go module `go test ./...` + `go vet ./...`、`git diff --check`。

## 5. 风险与边界

- **性能**：大租户每次快照加载需展开全量组成员边；B3 先全量加载 + 深度上限，观察指标后再决定是否增量缓存（缓存仍受版本对账约束）。
- **版本风暴**：SCIM 批量推组必须在一次事务内只 bump 一次；逐条 bump 会让授权侧持续重载。
- ** machines 边界**：R-09 service account 不属于 SCIM Group，机器主体授权独立设计，避免把机器身份挂到 HR 组。
- **未决**：组删除后绑定行如何处理（随组软删一起撤回 vs 保留待恢复）。本评审倾向**一并软撤销绑定**，避免组重建后意外复活旧权限；实现前在 B3a 确认一次。

## 6. 实施顺序

- **B3a 前置修复**：`RemoveMembers` 加 groupID；SCIM 组全部写路径纳入 uow；嵌套组环检测（写时阻断 + 展开时兜底）。可独立提交、独立验收。
- **B3b 数据模型与读链路**：迁移 000028；`groupgrant` Module；`GormSource.LoadRoleBindings` 合并展开结果；读链路测试。
- **B3c 写链路与管理面**：`GroupGrantService`、`admincontract` 新意图/路由、handler、审计与失效；双库集成验收。
- **B3d 验收与文档**：ADR（若需记录组绑定仅 tenant scope 的决策）、ARCHITECTURE/TODO 同步、8 模块测试与 vet。

## 7. B3a 实施记录（2026-12-05）

**已完成，代码在工作区，尚未提交。**

1. `RemoveMembers(ctx, groupID, memberID)` 签名修复，Gorm / Memory 两个 Implementation 与 SCIM PATCH 调用方同步；新增仓储与端点测试，证明从 A 组移除成员不影响 B 组。
2. SCIM Group 的生产写入口收敛为 `Delete` / `CreateWithMembers` / `UpdateWithMembers` / `ApplyMemberChanges`：每个调用只打开一次 `uow.Change`，数据变更、`policy_version` 递增与 outbox 同事务；SCIM `version` CAS 保留在事务内，冲突整批回滚且不跳版本。PATCH 的多个成员操作先在 Router 归一化为 `[]domain.MemberChange`，再一次提交。其余仓储单方法降级为存储原语，生产路由不再直接调用。
3. 环检测做成仓储包内共享纯逻辑 `validateNoCycle`：仅对新增的 `Group` 成员读全图并检查间接环与自环，写入前拒绝；Gorm / Memory 共用同一份规则。
4. 验收：admin-apiserver 全量测试通过；11 个 Go module `go build` / `go vet` 通过；`git diff --check` 无错误。真库集成测试 `TestSCIMGroupWritesBumpPolicyVersionOnce` 已编写，但本地无 `TEST_PG_DSN` 而跳过，需在 DB 环境补跑以证明版本递增与 outbox 条数。
5. 边界记录：用户删除目前不清理 `scim_group_members`（展示可能残留），B3b 的展开器必须过滤非 active 用户，不能依赖清理。

## 8. B3b 实施记录（2026-12-05）

**已完成，代码在工作区，尚未提交。**

1. 迁移 `000028_group_role_bindings`：PG/MySQL 双库建表；PG 用 partial unique index，MySQL 用 generated `active_slot` 表达「当前有效」唯一约束；`down.sql` 直接删表。已登记 `migrate` 声明并更新计划/截断测试的期望版本。
2. 新深模块 `packages/go/platform/groupgrant`：`Expander` 是纯逻辑（组图 + 绑定 → `[]rbac.RoleBinding`），自身负责嵌套遍历、直接/间接环阻断、深度上限 10（超限 `ErrDepthExceeded` 使快照整体失败）、去重、租户过滤、活跃用户过滤、过期过滤；`Reader` 是唯一存储 adapter，经 `db.TenantOf`/`db.QueryTenant` 查询，角色/组软删或跨租户的绑定自动失效。模块对外只暴露 `Load` / `Expand` 两个入口。
3. 读链路：`policysnapshot.GormSource.LoadRoleBindings` 合并用户直绑与 `GrantSource.Load` 的组来源绑定，并按 `(subject, role, orgID, inherit, expiresAt)` 去重；组来源加载失败直接返回错误，使快照 fail-closed。`NewGormSourceWithGrants` 仅为测试替换 seam，生产构造不变。
4. 验证：`groupgrant` 单元测试覆盖嵌套/双类环/深度上限/重复成员/停用用户/过期/跨租户/租户守卫；`policysnapshot` 真库集成测试覆盖「组来源放行 → 移除成员并 bump 版本 → 下一次判定拒绝 → 加载失败返回错误」（本地无 `B1_DB_DSN` 时跳过）；11 个 Go module `go build` / `go vet` 绿；全量测试中仅剩既有 `deploycontract` / `migcontract` 漂移与一次可复现即消失的 captcha 时序用例。
5. 边界：B3b 只交付读链路，尚无组绑定写入口与管理面；`group_role_bindings` 当前无数据来源，需 B3c 补 `GroupGrantService` 与 `admincontract` 路由。组删除时的绑定软撤销也在 B3c 一并处理。

## 9. B3c 实施记录（2026-12-05）

**已完成，代码在工作区，尚未提交。**

1. 写深模块：新增 `repository.GroupGrantRepository` 与 Gorm/Memory 两个 Implementation。Gorm 写口用 `uow.Change` 把绑定数据、`policy_version`、outbox 放同一事务；引用校验（组未删除且同租户、角色同租户且 tenant scope、非 `superadmin`、当前有效绑定不重复）也在事务内完成，避免检查后漂移。撤销为幂等软撤销，重复撤销返回 404 且不再 bump 版本。
2. 组删除联动：`GormSCIMGroupRepository.Delete` 在同一次 uow 中软撤销 `group_role_bindings`，避免组重建后旧授权复活。
3. 管理面：新增 `service.GroupGrantService`；有效授权查询复用 `groupgrant.Reader.LoadForGroup`，与授权快照共用同一展开逻辑，管理端不再另写权限推导。`admincontract` 新增 `GROUP_BINDING_ADD` / `GROUP_BINDING_REMOVE` 两个意图与 5 条路由（增/删/列表/有效授权/组选择器）；gin 按 route ID 分发，前端生成契约、写动作与 `http-write-port.ts` 的 routeID 执行器表同步更新，权限沿用 `console:admin` 的 `/api/v1/*` 通配。
4. 验证：管理端全量测试通过（含新增仓储/服务/handler 测试）；前端 `tsc --noEmit` 与 122 项 node 测试通过；auth-service 新增来源隔离真库用例（撤销用户直绑不影响组来源、逐条撤销组绑定后拒绝，本地无 `B1_DB_DSN` 跳过）。
5. 边界与待验收：真库用例 `TestGroupGrantWritesBumpPolicyVersionOnce` 验证新增/重复拒绝/撤销/组删除共 5 次版本递增与 policy outbox 计数，本地无 `TEST_PG_DSN` 跳过；B3d 需在 DB 环境补跑 B3a/B3b/B3c 三个真库用例，并确认 PostgreSQL/MySQL 双库唯一约束与 down 迁移。console-web 仍无组管理 UI，本批只交付服务端与契约。

## 10. B3d 验收与文档（2026-12-05）

**已完成；真库用例因本地无 DB 环境留待 CI 补跑。**

1. ADR：新增 [ADR-0012](../../adr/0012-group-role-bindings.md)，记录「独立 `group_role_bindings` + 快照展开、只支持 tenant scope、org-scoped 另立 ADR、写入同事务、环与深度 fail-closed」的定案；`docs/README.md` 索引同步至 0012，`ARCHITECTURE.md` §6.2 组绑定段落链接该 ADR。
2. 双库迁移静态复核：PG `000028_group_role_bindings.up.sql` 用 partial unique index `uq_group_role_binding_active (tenant_id, group_id, role_id) WHERE revoked_at IS NULL`，MySQL 用 generated `active_slot` + 唯一索引表达同一“当前有效唯一”语义；`down.sql` 均为 `DROP TABLE IF EXISTS`；`migrate` 声明 Version 28 已登记。`active_slot` 长度 114 = 3×36 + 2 个分隔符，覆盖固定长度 ID，撤销后置 NULL 释放槽位。
3. 验收：本批无新增 Go/TS 代码，复用 B3a～B3c 的全模块 build/vet/测试证据；`git diff --check` 无错误。B3a/B3b/B3c 三个真库用例（SCIM 版本递增 + outbox、组来源即时撤销、组绑定版本递增 + outbox）本地无 `TEST_PG_DSN` / `B1_DB_DSN` 跳过，本机无 Docker 守护进程与 PG/MySQL 可执行文件，须在带 DB 的 CI 环境补跑。
4. R-08 边界：本批不交付 console-web 组管理 UI；org-scoped 组绑定、机器主体（R-09 service account）均不在 B3 组授权范围。
