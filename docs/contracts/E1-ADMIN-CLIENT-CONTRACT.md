# E1 管理提交与运行时客户端契约（服务端/前端已实现）

本文件记录 E1 已落地的接口事实，供后续批次与接入方使用；它不是完整 IAM 验收声明。
规则来源见 [ADR-0001](../adr/0001-separate-account-and-organization-membership.md)、
[ADR-0004](../adr/0004-authoritative-permission-revocation.md)、[ADR-0006](../adr/0006-explicit-revocation-scopes.md)、
[ADR-0007](../adr/0007-refresh-commit-and-result-recovery.md)、[ADR-0010](../adr/0010-explicit-federated-identity-linking.md)。

## 1. 建号与组织分配（P1-04 / P1-10）

- `POST /api/v1/users`：手机号与邮箱至少一项。空标识不再做唯一性预检查（000015 的唯一索引本来排除空值）；
  非空标识先做一致性预检查，数据库唯一约束仍是最终防线，冲突统一映射为 `CONFLICT`。
- 请求带 `org_ids` 时，账号、组织存在性复核、主成员关系、权威版本与 outbox 在
  `CreateWithOrgs` 的同一主库事务提交。任何校验或写失败整体回滚，不留半成品用户。
  建号与租户级分配分别授权；组织管理员不能借此扩大可见集合。
- 请求头 `Idempotency-Key` 进入 `uow` 操作收据：同操作者/身份域/租户/动作/输入重放返回已提交用户；
  同一键不同输入返回 `CONFLICT`。输入指纹不含密码或哈希。
- 状态词汇：域/数据库只有 `active`、`suspended`。管理 UI 的 `disabled` 仅在 adapter 中映射，
  读到 `suspended` 显示为停用，提交停用映射为 `suspended`；UI 不能把 `suspended` 读成 `active`。

## 2. 管理员显式全局下线（C3 UI）

- `POST /api/v1/users/:id/logout-all`：唯一范围判定为 `Target=account`，先递增权威
  `credential_version` 再写撤销标记；不因为携带 UserID 就退化成单会话/单 Token 撤销。
  关键步骤失败返回 503，不返回伪成功。撤销成功后写 `user.logout_all` 审计事实；审计写入
  失败同样返回 503。控制台“强制下线”已接此端点，不再是 localOnly。

## 3. 运行时客户端登记（P2-01）

租户级路由（全部经过既有鉴权/ABAC，默认拒绝）：

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/v1/apps` | 登记客户端；confidential 的 `client_secret` 仅本次返回 |
| GET | `/api/v1/apps` | 列表 |
| GET | `/api/v1/apps/:id` | 单个客户端 |
| PATCH | `/api/v1/apps/:id` | 更新策略/状态；同一校验全程生效 |
| DELETE | `/api/v1/apps/:id` | 删除 |
| POST | `/api/v1/apps/:id/secret` | 轮换 confidential secret，明文仅本次返回 |

策略约束与 C1 执行链路一致：

- `public` + `none` 使用 PKCE；`confidential` + `client_secret_basic` 使用 bcrypt 校验。
  类型与认证方法不匹配、无 `authorization_code`、含未登记 grant 均拒绝。
- `redirect_uri` / `post_logout_redirect_uri` 精确匹配、禁止通配符与片段，仅 https
  或登记的本地回环 http；没有“同源即允许”的宽松替代。
- 默认 scope `openid profile`，默认 resource `iam-userinfo`。应用注册不能索取管理 API
  audience 或 admin scope；管理客户端由相应租户/平台权限另行维护。
- `status` 为 `active`/`disabled`，停用后 C1 每次读取当前客户端策略即拒绝兑换/刷新/资源访问。
- 内置客户端（`is_builtin=true`，由 seed/deploy 登记，如 `console`/`pages-web`）不能删除，也不能提交 `status=disabled`；两种操作返回校验错误。其他策略字段与重新启用仍可提交，管理端注册接口不接受 `is_builtin`。
- 写操作经 UoW 递增权威策略版本并写 outbox，不依赖旧缓存放行。
- 控制台应用页改为 live：刷新后读取服务端数据；secret 只在创建响应展示一次。

## 4. SDK / 前端消费既有服务端契约（C2 / C3 / C4）

- `packages/sdk-js`：login/ssoLogin 可提交一次性 `authorization` 绑定并读取 `authorization_url`；
  暴露 `enrollMfa(mfa_token)` 与 `confirmMfa(code, mfa_token)`；refresh 支持 `request_id`。
- `packages/sdk-react`：归一化 `NEEDS_MFA`、`MFA_ENROLLMENT_REQUIRED`、`MFA_RECOVERY_REQUIRED`
  三种挑战码；`authorization_url` 存在时优先于本地 PKCE 生成；受限绑定/恢复重绑走
  `mfaEnroll → mfaConfirm`，确认首码后才完成事务。`TokenSession` 在轮换前持久化
  `request_id`，网络失败重试沿用同一 ID，成功后清除。
- `apps/pages-web`：MFA 页按 `purpose=enroll` 进入受限绑定视图；普通密码+因子仍走原验证视图。
- `apps/console-web`：身份来源页新增受控预置表单，提交到 `POST /api/v1/identity-mappings`；
  邮箱只是资料，不参与主体归属，绑定仍需可信 actor 与稳定 subject。

## 5. 本批边界

- 自助联邦绑定 UI、真实 IdP/LDAP/SAML、真实浏览器端到端、Kafka/MySQL 业务 profile、
  多副本完整矩阵、Back-Channel Logout 与最终部署均不在 E1 验收范围；相关服务端规则沿用 C2～C4 契约。
- 管理 HTTP token 全矩阵未以 UI 浏览器真实操作证明；本批以真库服务层 + 正式 auth 二进制
  独立 RP 登录验证“新注册应用可实际登录”，管理端路由注册以无 token 401 证明存在。

## 6. 角色权限集合保存

- `PUT /api/v1/roles/:id/permissions` 显式提交 `current_permission_ids`（读取基准）和 `permission_ids`（目标集合）；空数组有效，缺失或 null 无效。ID 去空白、排序、去重，最多 1000 项。
- 服务端锁定租户权威行及角色，复核租户级维护权限，仅新增权限检查操作者的既有授予上限；所有引用必须属于当前租户。
- 当前已是目标时返回成功且不递增策略版本；否则基准不匹配返回 409 `CONFLICT`。撤销、授予、一次策略版本递增及 outbox 同事务提交，任一步失败整体回滚。
- 返回 `permission_ids` 和 `policy_version`。`Idempotency-Key` 沿用操作者/身份域/租户/动作/规范输入的持久回执；回取前仍检查当前维护权限。
- 控制台只提交一次请求，冲突时刷新服务端基准并保留草稿。旧的单项 POST/DELETE 端点继续可用。
- `GET /api/v1/roles` 的每个角色项内嵌 `permission_ids`（当前角色全量权限 ID，无权限时为 `[]`），控制台列表不再逐角色请求 `GET /roles/:id/permissions`；单项读取端点保留。
