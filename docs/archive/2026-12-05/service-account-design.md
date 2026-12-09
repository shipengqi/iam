# R-09 机器身份设计定案（2026-12-05）

> **归档（2026-12-09）**：R-09 已完成，以下内容只读；当前待办见 [TODO.md](../../TODO.md)，现行设计见 [ARCHITECTURE.md](../../ARCHITECTURE.md)。
>
> 对应总报告 [design-review.md](../../reviews/2026-12-05/design-review.md) §3 R-09。本文是当时的设计真相源；实现记录追加在 §6。

## 1. 决策

机器主体**不新建 users 行、不进入 SCIM Group**（R-08 评审的 machines 边界）。载体是现有 `apps` 表中登记了 `client_credentials` grant 的 **confidential + client_secret_basic** 客户端；签发出的 token `sub = svc_<id>`，与用户 ID（`u_…`）不重叠，用户 token 无法冒充机器主体。

- **subject 类型**：机器 subject 为 `svc_` + 32 位 ID（与 `u_…` 同样固定长度），在 `apps.service_account_id` 生成并存留；token claim `sub` 即此值。新增 `actor_type` claim（`user` / `service`）供审计与 introspect 区分；缺省按 `user` 处理，旧 token 语义不变。不用 `svc:<clientID>` 是因为 clientID 最长 128，放不进 `role_bindings.user_id VARCHAR(36)`。
- **grant 注册**：`client_credentials` 加入 app_service 的允许集合，但仅对 confidential + `client_secret_basic` 开放；public app 或 `authorization_code` 专属 app 不得登记。该 grant 与 `authorization_code` 互斥（app 的 grant_types 二选一族）。
- **签发**：`/oauth2/token` 接受 `grant_type=client_credentials`，`client_secret_basic` 必填，禁止 `client_secret_post`。租户从 path/surface 取得（**没有 code 可派生租户**，这是与现有 grant 的关键差异），经 `Admit` fail-closed；scope/resource 走 `client.Check`。签 access token，不签 ID token、不签 refresh token；无 session/family。
- **门禁**：`credentialgate.Facts` 增加 `ActorType`。机器主体跳过 `checker.Check`（无用户凭据代际）与 consent check，但**仍做** client 策略、租户准入、撤销检查；strict 模式下 checker 依赖仍必须在构造期注入，机器主体跳过调用不等于放宽装配要求。
- **角色来源**：机器主体通过 `role_bindings.user_id = svc_<id>` 取得租户级角色（`source_type=tenant`）。由于 `role_bindings.user_id` 外键指向 `users(id)`，需迁移放宽该约束；admin 侧校验绑定引用时，对 `svc_` subject 改为校验同名 client 存在且同租户、grant 为 `client_credentials`，不查 users。
- **鉴权与审计**：`ValidateToken` / `Authorize` / introspect 复用现有 subject → roles 路径，`svc_` subject 自然命中租户级绑定；introspect 响应与审计事件记录 `actor_type=service`，`user_id` 返回 `svc_<id>`。审计 actor 写入统一走新增的 actor seam，分散的 `ActorID` 赋值点不改。

## 2. 为什么不是其他方案

- **新建 service_accounts 表 + 独立主体**：与 apps 的 client 凭证重复，双份 secret 生命周期；主流实现（Keycloak service account / 各类 client_credentials）都让 client 直接承载机器身份。
- **复用 user 行建机器用户**：审计 actor 与真人账号混淆，且会被 SCIM 推送/JIT 关联污染；评审 R-09 明确要求主体分离。
- **给 token 塞 roles claim**：token 里的角色是缓存权威，撤销后仍可越权，违反 ADR-0004；角色仍从策略快照按 subject 读取。

## 3. 验收口径

1. confidential app 登记 `client_credentials` 后可用 Basic 凭证换到 access token；public app / 未登记该 grant 的 app / `client_secret_post` 均被拒。
2. token `sub = svc_<id>`、`actor_type = service`，无 refresh_token / id_token；错误租户 path 被拒。
3. `svc_` subject 绑定租户角色后，introspect 能鉴权并通过 `ValidateToken`；撤销绑定后下一次判定失败。
4. 用户 token 的 `sub` 不带 `svc_` 前缀；审计事件记录 `actor_type=service`。
5. 迁移 000029 在 PG/MySQL 双库放宽 `role_bindings.user_id` 外键，既有用户绑定不变；down 迁移恢复外键。

## 4. 实施顺序

- **R-09a**：迁移 000029 + domain/app_service 允许 `client_credentials` + admin 绑定校验支持 `svc_` subject。
- **R-09b**：token 端点与 Flow 签发机器 token + credentialgate ActorType + claims。
- **R-09c**：introspect/gRPC 审计 actor + 全套测试 + 文档与提交。

## 5. 实施记录（2026-12-05）

**已完成，代码已本地提交。**

1. **R-09a 数据与注册**：迁移 `000029_service_accounts`（PG 加 `apps.service_account_id` + 唯一索引、放宽 `role_bindings.user_id` 用户外键；MySQL 加列 + 唯一索引，其 composite membership FK 不覆盖 tenant 级绑定）；`migrate` 声明与计划测试同步至 000029。`domain.App` 加 `ServiceAccountID`；`app_service` 允许 `client_credentials`（仅 confidential + `client_secret_basic`、与其他 grant 互斥、无需 redirect_uri、机器 scope 自定义但禁 admin 词），创建/更新时生成或清空 `svc_` subject；GormAppRepository 写该列并按 subject 查询；`RBACAdminService.validateBindingRefs` 对 `svc_` subject 改为校验同租户 service account app，强制 tenant scope，不查 users。
2. **R-09b 签发**：`oidc.Client` 映射 `ServiceAccountID`；`Flow.ClientCredentials` 走 client 认证 + `client.Check("client_credentials")` + 租户准入 + gate（actor=service 跳过用户代际/consent，保留 client 策略/撤销），只签 access token；`TokenClaims` 新增 `actor_type` 并接入签发/验签；`/oauth2/token` 分派 `client_credentials`（租户来自 path/header、强制 Basic、无 code/refresh）；discovery 声明该 grant。
3. **R-09c 鉴权与审计**：credentialgate `Facts.ActorType` 与 memo key；`identity.ActorTypeFor` 是 actor 唯一口径，`Resolve` 对机器跳过用户 active 查询；gRPC `ValidateToken`/`Authorize` 响应与 introspect 响应新增 `actor_type`；SDK `Decision`/gRPC & HTTP 解析同步。proto 用 buf 生成（本机无 protoc 二进制）。
4. **验证**：11 个 Go module build/vet 全绿；auth-service 全量测试通过（新增 flow 签发/gate actor 测试）；admin-apiserver 全量测试通过（新增 app 策略测试）；SDK 测试通过。`git diff --check` 无错误。真库迁移与 svc 绑定端到端需 DB 环境补跑。
5. **边界**：console-web 无 service account 管理 UI；机器权限的即时撤销依赖 `role_bindings` 版本递增与快照重载；禁用/删除机器 app 目前只让取新 token 失败，已签发 token 在过期前仍有效（后续可接入 app status 门禁）。
