# 权限认证机制审查缺口清单（2026-11-29，已归档）

> **状态：已被取代，仅作历史追溯。** 2026-12-01 移入 `docs/archive/2026-11-29/`。本文的 P0-1/P1-1 编号体系与 11-30 轮的 P0-01/P1-01 体系**不兼容**，不要混用；当前待办与实施顺序以 [reviews/2026-11-30/07-IMPLEMENTATION-PLAN.md](../../reviews/2026-11-30/07-IMPLEMENTATION-PLAN.md) 和 [00 总览](../../reviews/2026-11-30/00-OVERVIEW.md) 为准。文中“已完成/✅”是 11-29 当时的结论，不构成当前验收。

> 本文原为**全局审查的单一真相源**：记录「最初设计」与「当前实现」的偏差，按 P0 → P1 → P2 顺序实现。
> 设计依据见 [ARCHITECTURE.md](../../ARCHITECTURE.md) §0/§3/§5/§6/§11/§12，历史演进见 [HANDOFF.md](HANDOFF.md)。
> 每条格式：设计依据 → 现状（含证据）→ 影响 → 验收标准。实现完成后把状态改为 ✅ 并注明提交。

## 总评

核心边界（§3：auth 负责认证鉴权、admin 只 CRUD）在服务端已贯通；但「完整机制」不成立：**边界符合、机制不完整、对外接入层（SDK/前端/标准协议）基本未落地**。

---

## P0 — 直接冲击核心架构承诺

### P0-1 JWKS 无持久化，多副本互不相认 【✅ 已完成 2026-11-29】

- **设计依据**：ARCHITECTURE §0 存储分层「JWKS → 进程内存（DB 持久化 + MQ 失效 + 版本对账）」；§9 数据模型含 `jwks_keys.version`；§3 明确 auth-service 无状态可水平扩展。
- **现状**：`apps/auth-service/cmd/auth-service/main.go:99` 启动即 `oidc.NewKeyManager` + `GenerateKey()`，随机生成 RSA key。全仓无 `jwks_keys` 表、无 version 字段、无跨实例同步。
- **影响**：两个 auth 副本签发密钥不同——A 实例签的 token 到 B 实例验签失败。用户确认的「auth 无状态可水平扩展」是纸面承诺，**这是最高优先级**。
- **落地情况**：双方言迁移 `000012_jwks_keys.*`（kid PK / private_key TEXT 加密 / public_key / status / version，PG 部分唯一索引保证单一 active）；`oidc.KeyManager` 新增 `ImportKeys/ExportKey/HasActiveKey`，`oidc.GormKeyStore` + `EnsureActiveKey` 启动时从 DB 加载（缺失才生成并持久化），私钥经 `platform/secret` AES-GCM 加密（未配 `IDP_ENCRYPTION_KEY` 时明文并警告）；`main.go` 装配切换，`main_wiring` 断言守护。
- **验收结果**：内存替身单测 3 条（跨实例共享、幂等、非法 PEM fail-closed）+ 双库真库 `GormKeyStoreCrossInstance`（A 签发 → B 验签、重载不轮换）；反向验证"不导入已有 key"后跨实例用例变红并撤销。PG + MySQL 均通过。
- **剩余**：密钥轮换的 MQ 广播未做（当前轮换需重启实例加载新 active key）——低频运维操作，纳入 P1 后续。

### P0-2 SDK 不暴露 Authorize，「所有 app 走 auth-service」无载体 【部分完成 2026-11-29：Go SDK + 示例】

- **设计依据**：ARCHITECTURE §3「所有 app 的鉴权入口」、§11「JS/React/Go SDK，Go SDK 本地 JWKS 校验 + introspection + tenant/org context」。
- **现状**：`packages/go/sdk/client.go:44-169` 只有 `New/Discovery/AuthCodeURL/Exchange/Userinfo/Refresh`；`packages/sdk-js/src/index.ts:76-219` 与 `packages/sdk-react/src/index.ts` 只有 `authorizeURL`，无 introspect/鉴权。唯一 Authorize 调用方是 admin（`internal/auth/middleware.go:65`）。`packages/go/sdk/doc.go` 声称的能力未实现。
- **影响**：「其他 apps 也跳 auth-service 鉴权」没有可复用客户端；仓库无示例业务 app 跑通完整闭环。
- **已落地（Go 服务端 app）**：`packages/go/sdk/authorizer.go` 新增 `Authorizer` + 最小 `AuthRPC` seam，`Authorize/ValidateToken` 经 gRPC 委托 auth-service；`WithOrgID/WithAttrs` option；可选 TLS/mTLS，`doc.go` 与实际导出对齐（明确本地 JWKS 验签仍未实现）；`examples/sdk-authorize/` 最小示例展示业务 app 用 token + 资源模板调用鉴权（已加入 go.work 并编译通过）。
- **验收结果**：SDK 单测 5 条（token/路由透传、校验失败不 RPC、策略拒绝干净 false、传输错误显式返回、缺地址构造失败）+ 跨模块端到端 `TestSDKAuthorizerAgainstRealServer`（SDK 客户端连真实 gRPC server，验证身份/判定/角色/org/attrs 全链路）；反向验证 SDK 丢 token 后变红并撤销。
- **剩余（拆为独立项 P1-6）**：JS/React SDK 无法直接调 gRPC，需 auth-service 新增 HTTP introspect/authorize 端点 + CORS + 限流后才能封装。新增认证面需明确安全模型（谁能调），与 P2-3/P2-6 耦合，单独排期。

### P0-3 superadmin 语义与设计冲突，且引导路径自相矛盾 【✅ 已完成 2026-11-29：方案 A】

- **设计依据**：ARCHITECTURE §6.2「平台超管 `dom=system` 跨租户；租户超管 `dom=t:{id}`」。
- **现状**：
  - 实现是租户内 role code 字符串判定（`apps/auth-service/internal/grpcserver/server.go:40,414-423`）；seed 把 superadmin 绑在 `bootstrap` 租户的 `root` 组织（`configs/seed.example.json:63-70`），操作其它租户须分别绑定。
  - **自相矛盾**：`server.go:413` 注释写「放行不依赖策略快照、角色来源是 DB 直读」，但上一轮已改为角色从策略快照读（`:403-405`）。若快照加载失败会 503 fail-closed——「引导阶段策略表未初始化也能放行」的目标实际不成立。
- **影响**：平台级操作需要跨租户绑定；引导路径在策略表不可用时把自己锁死；注释误导后续维护者。
- **决策**：用户授权我选择，**采用方案 A**（role code 全局语义）。理由：`roles.tenant_id` / `role_bindings.*` 均有外键指向 `tenants(id)`，真正的 `dom=system` 要改 schema + rbac model + seed + 仓储，代价与收益不匹配；方案 A 的「平台级角色命中即全局放行」是业界标准做法（Zanzibar / OPA 同类）。
- **落地情况**：
  - `CodeSuperAdminRole` 常量注释明确全局语义：角色授予即平台超管，对任意租户资源放行；角色数据仍在 `role_bindings`（满足 FK），code 命中即全局效力；来自策略快照（与 Enforce 共用），撤销按 MQ + TTL 最终一致。
  - 消除矛盾注释（原称"DB 直读、不依赖快照、引导期凭空放行"）；明确**放弃**"策略表未初始化也能放行"——角色真相源就是策略表，引导由 `IAM_SEED_FILE` 写入角色+绑定承担。
  - 跨租户路径验证：admin `/api/v1/tenants/:id` 用 path 参数指定目标租户，`GormTenantRepository` 走 `db.System("tenant-management")` 豁免；superadmin 的 token tid 是绑定租户（bootstrap），平台端点可用。
- **验收结果**：`TestAuthorizeSuperadminBypassesPolicy`（含 bypass Enforce 断言）、`TestAuthorizeSuperadminStillRequiresTokenTenantMatch`（ tenant 一致性不被 superadmin 绕过）、`TestAuthorizeNoSnapshotFailsClosed`（token 里自称 superadmin 也 fail-closed）。反向验证去掉短路后变红并撤销。
- **未实现**：真正的 `dom=system` 跨租户域（方案 B）——若未来需要"superadmin 不占任何租户绑定"的严格语义，按 P2-8 一并处理。

---

## P1 — §6.3 策略同步六条机制只落地一半

### P1-1 policy_version 对 RBAC 策略变更不递增 【✅ 已完成 2026-11-29】

- **设计依据**：§6.3 第 2 条「每次角色/权限/组织变更递增 policy_version」。
- **现状**：仅两处递增——`admin/internal/service/tenant_service.go:144`（地域变更）、`:204`（UpdateConfig）。角色绑定/权限/组织变更不递增；admin 甚至无角色/权限写端点（见 P2-5）。
- **影响**：版本对账对 RBAC 完全失效，兜底只剩 30s TTL + MQ。
- **落地情况**：新增 `internal/policychange` 深模块收口「原子递增 version + 广播带真实 version 的 policy.changed」；`TenantRepository.BumpPolicyVersion` 用 SQL 表达式（并发不丢失）；组织树 Create/Update/Delete、ABAC CRUD、角色/权限/绑定写端点均经此编排。
- **验收结果**：单测 3 条 + 双库真库（串行 1→4 + 并发 10 次无丢失；组织创建 1→2；角色创建 1→2）；反向验证不注入编排后变红并撤销。

### P1-2 启动全量预热缺失 【✅ 已完成 2026-11-29】

- **设计依据**：§6.3 第 1 条「实例启动从 DB 全量加载策略」。
- **现状**：`rbac/enforcer.go:129-188` 首次鉴权请求才 `getSnapshot` 懒加载；`auth-service/main.go:210` 仅构造，无预热。
- **影响**：首请求承担加载延迟；策略表不可用时启动期不暴露问题。
- **落地情况**：`Enforcer.EnsureLoaded/LoadedTenants` + `Snapshot.WarmUp/EnsureLoaded/LoadedTenants`；main 启动列出租户逐个加载，失败即退出（fail-fast），`POLICY_RECONCILE_SECONDS` 可配对账间隔（默认 300s）。
- **验收结果**：WarmUp 逐租户加载单测；main_wiring 断言守护装配；PG/MySQL 真库读版本通过。

### P1-3 MQ 协议不完整：version 硬编码、无增量同步 【部分完成 2026-11-29：版本短路替代增量】

- **设计依据**：§6.3 第 3/4 条 `PolicyChanged{tenantID, version, changes}` + 增量 `addPolicy/removePolicy`。
- **现状**：`admin/internal/auth/policy_events.go:25-41` payload `Version:1`，用 `Affected/Reload` 代替 changes；auth 消费端 `main.go:222-227` 只调 `Invalidate` 走全量重载。
- **影响**：无按版本判断落后能力；变更风暴下整租户重载代价高。
- **落地情况**：admin `policychange.Service` 广播带真实 version 的 payload；auth `Reconciler.HandlePolicyEvent` 按消息 version 与本地基线比较——本地已加载同等/更新版本则跳过重载，否则失效+重载并按 DB 真实版本更新基线。MQ 与定时对账共用同一版本视图。
- **偏差说明**：**未实现真正的 `addPolicy/removePolicy` 增量同步**——payload 无细粒度变更集，且策略数据量小、变更低频，引入增量协议的脆弱性大于收益；版本短路已解决"重复全量重载"的实际问题。保留全量重载语义。
- **验收结果**：`TestHandlePolicyEventSkipsStaleMessage`（低版本跳过 / 新版本重载）；反向验证去掉短路后变红并撤销。

### P1-4 定时版本对账（5 分钟）缺失 【✅ 已完成 2026-11-29】

- **设计依据**：§6.3 第 5 条。
- **现状**：全仓无该 goroutine。租户配置靠逐请求 `Admit` 的 version 对账（30s TTL），RBAC 只有 30s 惰性过期。
- **影响**：MQ 丢消息后 RBAC 最长 30s 不一致；设计的「定时兜底」不存在。
- **落地情况**：`policysnapshot.Reconciler` + `GormVersionSource`（系统级读 tenants.policy_version），记录加载基线，周期比对 DB version，不一致即 Invalidate + EnsureLoaded 并更新基线；`Start(subCtx)` 后台循环随进程关闭。MQ 丢失后下一周期恢复一致。
- **验收结果**：单测验证"版本未变不重载 / 变化则失效+重载 / 重载失败不更新基线 / 重复对账幂等"；反向验证"永不重载"后变红并撤销；main_wiring 断言守护装配；双库真库读版本通过。

### P1-5 用户变更事件有发布无订阅 【✅ 已完成 2026-11-29：语义澄清】

- **设计依据**：§6.3 第 6 条「用户变更发事件清缓存」。
- **现状**：`admin/internal/service/user_events.go:36-55` 发 `user` 事件；auth 只订阅 `policy` 主题（`main.go:222`）。用户状态本来 DB 直读所以停用仍即时生效——**这条反而安全**。
- **影响**：改角色路径不存在（且无角色写端点）。
- **落地情况**：明确语义——用户状态靠 `UserActive` DB 直读即时生效、角色变更靠 `policy` 主题 + 版本对账，`user` 事件当前无消费者，仅作未来扩展点；`user_events.go` 加注释，`ARCHITECTURE.md` §6.3 标注"该条由 DB 直读 + policy 失效替代"。保留发布端（未来审计/会话清理可用），不留误导。

### P1-6 浏览器端 SDK 缺少 HTTP 鉴权通道 【✅ 已完成 2026-11-29】

- **来源**：P0-2 拆出的第二阶段。JS/React SDK 运行在浏览器，无法直接调 gRPC；当前 auth-service 无 HTTP introspect/authorize 端点。
- **影响**：前端 app 无法复用 auth-service 的集中鉴权决策。
- **落地情况**：auth-service `POST /api/v1/introspect` 经 `SetIntrospector` 注入本进程 `grpcserver.Server`，**与 gRPC Authorize 共用同一决策器**（无逻辑分叉）；复用 token 限流（token scope）+ CORS 白名单（P2-3/P2-6）。JS SDK `IAMClient.introspect()` 封装（Bearer + X-Tenant-ID，请求体无 user_id）；React 层可直接用 IAMClient，不重复封装。
- **验收结果**：handler 5 条（入参透传/校验/401 vs 200 拒绝/未装配 503）+ 真决策器端到端；JS SDK 3 条（契约/无伪造字段/错误语义）；反向验证 HTTP 不传 token 后变红并撤销。typecheck + 7 用例全绿。
- **边界**：调用方鉴权（谁能调 introspect）由网关白名单 / mTLS 承担，应用内不另做；浏览器场景必须配 CORS 白名单。

---

## P2 — 规范与工程缺口

### P2-1 OIDC 单点登出不完整 【部分完成 2026-11-29：RP-Initiated 已实现】
- 依据 §5.1：RP-Initiated Logout + Back-Channel Logout。现状仅自定义 `POST /api/v1/sso/logout`（`oidc_handler.go:103,156-201`），discovery 无 `end_session_endpoint`（`:205-218`），全仓无 `id_token_hint`/`logout_token`。
- **落地情况**：`end_session_endpoint` 写入 discovery；`GET/POST /oauth2/end_session` 验签 `id_token_hint`，撤销该用户凭据 + 清 SSO Cookie，校验 `post_logout_redirect_uri` 与已注册 client RedirectURI 同源（防开放重定向）后 302。
- **验收结果**：4 条测试（撤销+回跳/开放重定向拒绝/缺 hint 拒绝/discovery 声明）；反向验证去掉同源校验后变红并撤销。
- **剩余**：Back-Channel Logout（需客户端注册表加 `back_channel_logout_uri` + 会话跟踪），按 M1 范围延后。

### P2-2 nonce 未回传 ID Token 【✅ 已完成 2026-11-29】
- 依据 §12「state/nonce」。现状 nonce 解析后丢弃（`oidc_handler.go:267`、`oidc/flow.go:42`），`TokenClaims` 无 nonce（`oidc/keys.go:102-115`），ID Token 无 nonce claim。
- **落地情况**：AuthRequest.Nonce 经 CodeStore 保存到 Exchange，signTokens 把 nonce 写入 ID Token（access token 不带）；TokenClaims/VerifyToken 增加 nonce 字段解析。
- **验收结果**：`TestNoncePropagatesToIDToken`（ID Token 有 nonce、access token 无）；反向验证丢 nonce 后变红并撤销。

### P2-3 限流零实现 【✅ 已完成 2026-11-29】
- 依据 §0「限流计数器 → Redis」。现状 auth-service 无限流器，仅 `platform/cache/cache.go:64` 一行注释。
- **落地情况**：auth-service `internal/ratelimit` 固定窗口（Redis INCR+EXPIRE，多实例共享），login/register/captcha/reset/token 端点挂中间件；阈值 `RATE_LIMIT_LOGIN`/`RATE_LIMIT_TOKEN` 可配；Redis 故障 fail-closed。
- **验收结果**：真 Redis 固定窗口（前 N 允许，N+1 拒绝）、未配置 scope 放行、Redis 故障拒绝；反向验证"永不拒绝"后变红并撤销。

### P2-4 锁定策略「按租户可配」是假可配 【✅ 已完成 2026-11-29】
- 依据 §16.11 / `LoginPolicy`。现状配置 API 可写（`tenant_config.go:36-41`），但生产固定用 `lockout.DefaultPolicy()`（`auth-service/main.go:78`），运行期只消费 `CaptchaAfter`（`auth_usecase.go:131`）。
- **落地情况**：`lockout.Service.RecordFailure` 支持可选 Policy 覆盖；`AuthUsecase.recordFailure` 把已准入的 `cfg.Login`（max_failures / lock_minutes / backoff_factor）转为锁定策略传入；未配置字段回落默认基线。
- **验收结果**：lockout 层 override（2 次/3min 生效）+ usecase 层端到端（租户阈值=2 时第 3 次正确密码也被 403 锁定）；反向验证忽略租户策略后变红并撤销。

### P2-5 运行时无角色/权限写端点 【✅ 已完成 2026-11-29】
- 现状：`admin/internal/handler/router.go:113-165` 无 roles/permissions/role-bindings 写接口；`packages/cli/cmd/iamctl/main.go:34` 仅 tenant/org/user/version；只能改 seed 重启或人工写库。
- 影响：已运行系统无法授予新角色；也直接导致 P1-1 的 version 递增无处触发。

- **落地情况**：新增 `internal/repository/rbac_admin_repository.go`（roles/permissions/bindings/role_permissions 租户级 CRUD，写守卫）+ `internal/service/rbac_admin_service.go`（校验 + notifier）+ `internal/handler/rbac_admin_handler.go`；路由 13 个端点（`/api/v1/roles`、`/permissions`、`/role-bindings`、`/roles/:id/permissions`）；main 注入 notifier → `policychange.Bump`。删除角色/权限时级联清理关联。
- **验收结果**：真库 `TestRoleCreateViaServiceBumpsVersion`（写角色 → version 1→2）；反向验证不设 notifier 后变红并撤销；admin 9 包 build/vet/test + 双库真库全绿。

### P2-6 CORS 缺失 【✅ 已完成 2026-11-29】
- 依据 §2 三域名隔离。现状 HANDOFF §4.19 记载缺失仍未补；admin/auth 均 `gin.New()` + `gin.Recovery()`；console-web 靠 vite proxy 规避。
- **落地情况**：`packages/go/platform/httpmiddleware/cors.go` 共享中间件，白名单从 `CORS_ALLOWED_ORIGINS` 读取（逗号分隔），auth/admin 两个 http.Server.Handler 统一包一层；OPTIONS 预检 204，回显具体 Origin + Vary: Origin + credentials。
- **验收结果**：3 条单测（白名单放行/未知来源无头/预检 204）；反向验证去掉白名单校验后变红并撤销。

### P2-7 console-web 不是 OIDC 客户端 【✅ 已完成 2026-11-29】
- 依据 §0/§4.2「管理台作为 OIDC 客户端复用托管登录页」。现状 `console-web/src/api.ts:1-2` 手工填 Bearer Token（`components.tsx:190-200`），无授权码流程、无 refresh、无 401 重登。
- **落地情况**：console-web 改为标准 OIDC RP。`oidc.ts` 生成本域 PKCE verifier/state/nonce 存 sessionStorage，跳 pages-web `/login?{client_id=console,redirect_uri,api_base,state,nonce,code_challenge}`；SDK `authorizeURL()` 新增代理模式——URL 带外部 PKCE 参数时复用之且**不存 verifier**（verifier 始终只在 console 域）；pages-web 登录建 SSO Session 后 authorization 签 code 回 console；`completeLogin()` 校验 state 防 CSRF、用本域 verifier 经 SDK `exchangeCode()` 换 token 存 localStorage；退出走 `end_session` 带 `id_token_hint`。seed 新增 `apps` 幂等注册 console OIDC client。
- **验收结果**：SDK 5 条（代理模式复用参数/直接模式/半截参数忽略/exchangeCode envelope/错误语义）+ console 5 条（login 带 PKCE 跳 pages-web/state 不匹配拒绝/code 换 token 存会话/logout 跳 end_session/isCallback）；两次反向验证（去掉 state 校验、代理模式泄露 verifier）均变红并撤销。
- **自动刷新（后续补齐）**：SDK `session.ts` 实现 TokenSession——临期主动刷新、并发单飞（多次 401 只轮换一次）、轮换新 refresh token 原子写回、401 重试一次；app（console）只注入 TokenStore 适配（localStorage）与 `onExpired` 跳登录回调。后端把 refresh 失效统一映射为 401（`ErrRefreshInvalid`），503 保留本地状态可重试。验证：SDK session 7 条 + console api 集成 2 条（401→刷新→重试成功）；反向验证去 401 重试、破单飞均变红撤销。
- **边界**：token 仍经 SDK introspect 走 auth-service 鉴权，身份不来自前端入参。

### P2-8 Casbin dom 编码与权限缓存键偏离 【✅ 已完成 2026-11-29：设计文档对齐】
- 依据 §6.2 `enforce(sub,dom,obj,act)`、dom=`t:{tenant}`/`t:{tenant}/o:{org}`、缓存键 `iam:{tenant}:perm:{sub}:{dom}:{obj}:{act}`。现状 rbac model 为 3 参数 + 每 org 一个 enforcer 实例（`enforcer.go:18-33,83,190-242`），语义等价但契约不同；无逐元组结果缓存。
- 影响：功能到位，接口契约与设计不同；内存判定本身够快，性能影响有限。
- **落地情况**：ARCHITECTURE §6.2 顶部保留最初设计原文（4 参数 dom 编码），下方"实现偏离"标注明确现状为 3 参数 model + 每 org 一个 enforcer 实例、组织继承 check-time 过滤（语义等价）、superadmin 方案 A 全局语义、逐元组缓存键未实现。设计初衷与当前实现同时可读，不再误导。不强行重构 rbac model。

### P2-9 seed 密码 cost 低于基线 【✅ 已完成 2026-11-29】
- 依据 §12 bcrypt cost 12。现状 `admin/internal/seed/seed.go:322` 用 `bcrypt.DefaultCost`（10）。
- **落地情况**：seed 明文密码分支改用 cost 12（示例 seed 的 bcrypt hash 本就是 cost 12）。
- **验收结果**：真库 `TestSeedPlaintextPasswordUsesCost12` 断言落库 hash 的 cost=12。

### P2-10 `internal/protocol/` 目录结构偏离 【✅ 已完成 2026-11-29：设计文档对齐】
- **落地情况**：ARCHITECTURE §3 目录树改为实际结构（`handler/ oidc/ federation/ policysnapshot/ grpcserver/ tenantadmission/ ...`），加注说明最初设计的 `protocol/` 已拆为 `oidc/` + `federation/`，功能覆盖且更清晰，不重命名代码。

---

## 实现顺序

1. ~~**P0-1** JWKS 持久化~~ ✅ 已完成（`c6df5c6`）
2. ~~**P0-3** superadmin 语义~~ ✅ 已完成方案 A（`743c348`）
3. **P0-2** SDK Authorize —— Go SDK + 示例 ✅；浏览器端拆为 P1-6
4. ~~**P1-1** version 递增~~ ✅（`f56e735`）；~~**P2-5** 角色写端点~~ ✅（`见下`）
5. ~~**P1-2** 启动预热~~ ✅ / ~~**P1-4** 定时对账~~ ✅ / ~~**P1-3** 版本短路~~ ✅ / ~~**P1-5** 语义澄清~~ ✅
6. ~~**P1-6** HTTP introspect + JS SDK~~ ✅（依赖的 P2-3/P2-6 已完成）
7. ~~**P2-3** 限流~~ ✅ / ~~**P2-6** CORS~~ ✅ / ~~**P2-2** nonce~~ ✅ / ~~**P2-9** seed cost~~ ✅ / ~~**P2-4** 锁定可配~~ ✅；**P2-1 剩余 Back-Channel**
8. ~~**P2-8/P2-10** 文档对齐~~ ✅（保留设计原文 + 明确实现偏离）

## 已验证符合设计、无需改动

- 服务边界（§3）：auth 集中鉴权 / admin CRUD ✅
- Redis 存储分层（§0）：Session/验证码/授权码/Refresh/锁定 ✅
- Token 生命周期（§5.2）：15min / 7d 轮换 + 重放检测 ✅
- 组织树继承、角色层级+防环、ABAC 条件引擎（§6.2 / §4）✅
- 用户停用即时生效（UserActive DB 直读）✅
- 业务密码 bcrypt cost 12 ✅
