# HANDOFF — IAM 项目交接文档

> **2026-11-30 新 session 实施入口**：先读 [审查后实施交接](IMPLEMENTATION-HANDOFF-2026-11-30.md)，其中包含 ECS 环境、接手步骤、已定规则、实施依赖和验收要求。
> 本文主体为 11-28～11-29 的历史交接与演进记录；“已完成”和旧验证结论不代表当前完整功能验收。原始 auth 启动失败已在 ECS 复现，业务修复尚未实施。
> 当前规则看 ADR/ARCHITECTURE，缺陷及实施顺序看 [11-30 审查总览](reviews/2026-11-30/00-OVERVIEW.md) 和 [07 实施计划](reviews/2026-11-30/07-IMPLEMENTATION-PLAN.md)；本文与 AUDIT-GAPS 用于追溯历史。

---

## 一、项目现状（已完成）

> **文档导航（2026-11-29 清理）**：
> - `ARCHITECTURE.md` = **设计的单一真相源**（服务边界、RBAC 模型、存储分层、安全基线）。
> - `AUDIT-GAPS.md` = **待办与审查缺口的单一真相源**（P0/P1/P2 分级、证据、验收标准、实现顺序）。本文 §4.x 是**历史演进记录**，其中标注"被取代"的章节不代表当前实现。
> - 本文 = 交接说明 + 历史演进 + 环境与路径速查。**当前实现以代码为准，设计以 ARCHITECTURE 为准，待办以 AUDIT-GAPS 为准。**

### 1.1 技术栈与框架

- **Go 1.27**，Go workspace（`go.work`）管理 9 个模块。
- **HTTP 框架**：gin-gonic/gin v1.12.0。`gin.Engine` 实现 `http.Handler`，各 Router 的 `ServeHTTP` 委托给 engine。
- **数据库**：Postgres 18（pgvector）+ MySQL 26.10，**双方言迁移脚本均已实机验证**（`migrations/postgres`、`migrations/mysql`，当前 21 张业务表；迁移已到 000015，含 jwks_keys 持久化、唯一索引排除软删行与空字符串）。
- **缓存/会话**：Redis 7（验证码、限流锁定、SSO Session、MFA）。
- **核心依赖（均经 GitHub 调研选定）**：

| 用途 | 依赖 | 备注 |
|---|---|---|
| JWT/JWK | lestrrat-go/jwx/v3 | 替换手写签名 |
| OIDC SDK discovery | zitadel/oidc/v3 | OpenID 认证 |
| 字符验证码 | mojocn/base64Captcha | `image` 模式 |
| 行为验证码 | wenlng/go-captcha/v2 | `behavior` 点选模式，资源代码生成 |
| MFA/TOTP | pquerna/otp | RFC 6238 |
| 邮件 | wneessen/go-mail | |
| RBAC | apache/casbin | 20k star，组织维度 |
| CLI | spf13/cobra | iamctl |

- **OIDC 流程层保留自研**（PKCE/授权码/Refresh），理由：zitadel Provider 的 Storage 接口庞大且单租户假设，与多租户动态配置冲突；fosite 更新停滞。

### 1.2 已完成模块

- **模块 0~6**：租户/组织/用户/应用/品牌管理、OIDC 核心、账密认证、SSO（静默认证 + RP-Initiated 登出；Back-Channel 延后，见 §1.4）、双模式验证码。
- **租户可配置策略**（用户明确诉求）：`AuthPolicy`（`sso_enabled`、`captcha_mode`、`sso_session_ttl`…）、`PasswordPolicy`、`LoginPolicy`，通过 `GET/PUT /api/v1/tenants/{id}/config` 配置，`policy_version` 对账实现即时生效。
- **模块 7~10 基础能力**：MFA（TOTP + 恢复码）、邮件发送、Casbin RBAC、SDK（OIDC 客户端）、iamctl CLI、审计日志（MQ 异步）+ 通知发送。
- 全量 `go build` / `go vet` / `go test` 通过（Go 多模块 + 前端 SDK/console/pages；PG + MySQL 双库真库用例）；测试数量随迭代增长，不在此写死。
- **端到端已验证**：PG+Redis 下实测 SSO 开关即时生效、密码策略即时生效、双模式验证码、OIDC discovery、Gin 路径参数解析。

### 1.3 服务间通信现状（2026-11-29 更新）

auth-service 是**唯一的认证鉴权入口**：admin-apiserver 的 `WithAuth` 经 gRPC 单跳调用 `Authorize(token, resource, action, org_id, attrs)`，一次拿回身份、角色与判定；`WithABAC` 只读同请求内注入的判定结果，不再发第二次 RPC。`ValidateToken` 保留供服务间身份校验。双方共享 Postgres + MQ 用于异步事件，管理面不直读 auth 的 token/session/user 表。详见 §4.30/§4.31，设计依据见 ARCHITECTURE §3。

### 1.4 明确延后：Back-Channel Logout（P2-1 剩余）

- **已落地**：OIDC RP-Initiated Logout —— discovery 暴露 `end_session_endpoint`，`GET/POST /oauth2/end_session` 验签 `id_token_hint` 后撤销该用户全部凭据并清 SSO Cookie，`post_logout_redirect_uri` 必须与已注册 client 的 RedirectURI 同源（防开放重定向）。实测 4 条用例（撤销回跳 / 开放重定向拒绝 / 缺 hint 拒绝 / discovery 声明）。
- **未落地**：标准 **Back-Channel Logout**（RP 主动登出时通知所有已登录的 Client）。原因：需要客户端注册表新增 `back_channel_logout_uri` 字段 + 服务端跟踪"哪个用户在哪个 RP 建立过会话"，改动面涉及 `apps` schema、授权码签发链路与登出广播，按 M1 范围延后。
- **当前影响**：用户从 console/pages 登出后，其它已登录 RP 的本地会话不会收到通知——它们会在下次 API 请求经 auth-service 鉴权时（token 已被撤销）被动失效，而不是即时收到 logout token。这是**已知且可接受的行为边界**，不是缺陷隐藏。
- **恢复条件**：实现时需 ① `apps` 表加 `back_channel_logout_uri` + 迁移（双方言）；② authorize 签 code 时记录 `(user_id, client_id, sid)` 会话映射；③ `end_session` 向所有关联 RP POST 标准 `logout_token`（含 `events.back-channel-logout`）；④ 与现有 `platform/credentialrevocation` 的撤销语义对齐，避免重复撤销。详见 `AUDIT-GAPS.md` P2-1。

---

## 二、已完成：gRPC 服务间权威鉴权

### 2.1 已落地内容

- **`packages/go/proto`**（新模块，已加入 `go.work`）：`auth.proto` 定义 `AuthService` 的 `ValidateToken` / `GetSession` / `CheckUsers`，用 **buf v1.75 + protoc-gen-go v1.36.10 + protoc-gen-go-grpc v1.6.2** 生成 `auth.pb.go` / `auth_grpc.pb.go`。重新生成命令见 §4。
- **auth-service gRPC Server**（`internal/grpcserver/`，默认 `:18090`，env `AUTH_GRPC_ADDR`）：
  - `ValidateToken`：先用 `oidc.KeyManager.VerifyToken` 本地验签（快速路径），再用 `GormStateReader` 查**权威状态**——用户是否 active、实时角色（`role_bindings` + `roles`）、租户 `policy_version`。角色以 DB 为准，**不合并 token 中的旧角色**，避免撤销角色后仍越权。
  - `GetSession`：复用 `sso.RedisStore.Get`，并校验用户仍 active。
  - `CheckUsers`：批量返回 `active` map，查不到的用户一律 false（fail closed）。
  - 错误码：`TOKEN_MISSING` / `TOKEN_INVALID` / `TOKEN_EXPIRED` / `TOKEN_REVOKED` / `TENANT_MISSING` / `TENANT_MISMATCH` / `USER_DISABLED` / `STATE_UNAVAILABLE`。
  - 与 HTTP server 并存，共享同一 `db.Store` / Redis / 密钥环；启动时监听，退出时 `GracefulStop()`。
- **admin-apiserver gRPC Client + Gin 中间件**（`internal/auth/middleware.go`）：
  - 启动 `grpc.NewClient(AUTH_GRPC_ADDR)`（默认 `localhost:18090`，内网 `insecure`，后续可换 TLS），注入 `handler.WithAuth(client)`。
  - 从 `Authorization: Bearer <token>` 提取 token，附带 `X-Tenant-ID`（可选）调用 `ValidateToken`；token 中的 `tid` 为权威租户，**覆盖**客户端传来的同名头。
  - 校验失败返回 401（统一错误码 `UNAUTHORIZED`，details 带 auth-service 的 error_code）；gRPC 不可用返回 `AUTH_UNAVAILABLE`。
  - 平台级端点 `/api/v1/tenants*` 额外要求 `superadmin` 角色，否则 403。
  - 成功时把 `userID / roles / policyVersion` 注入 `gin.Context`，并把 tenant/user 注入 `request.Context()`（供 `domain.WithTenant` 与审计使用）。
- **边界约束**：admin-apiserver 不再直接读 auth-service 的 token/session/user 表；租户级查询全部经 `db.Store.Query(ctx, spec)` 注入 `tenant_id`（构造子 `Tenant()` / `TenantOf(ctx, table)`），系统级查询经 `System(reason)` 豁免（2026-11-29 深化，见 §4.22；旧的 `Store.Scoped`/`Store.Raw` 导出已删除）。
- **测试**：gRPC Server 用 bufconn 内存连接做单测（4 个测试函数）；中间件做 5 个单测（缺 token / 上下文注入 / 错误码透传 / superadmin 守卫 / gRPC 故障）。原有测试未改一行。
- **真实端到端已通过**（PG + Redis + 两个服务 + gRPC 同时运行，OIDC PKCE 取 token）：
  - 不带 token 请求 `GET /api/v1/tenants` → **401** `UNAUTHORIZED / TOKEN_MISSING`。
  - 带有效 token → **200**，返回真实租户数据；`superadmin` 角色来自 DB（实测绑定后平台端点放行，未绑定则 403）。
  - 带 token 且伪造 `X-Tenant-ID: spoofed` 请求 `/api/v1/orgs` → **200**（token 中的 `tid=t_test` 覆盖伪造头）。
  - 运行中把该用户 `status` 改为 `disabled`，旧 token 立即返回 **401 / USER_DISABLED**；恢复 `active` 后同一 token 恢复 **200**——证明用户停用实时生效。
  - 修复了 `GormStateReader.RolesForUser` 复用带 `user_id` 条件的 GORM 句柄导致角色查询报错的问题（已重新获取 scoped 句柄）。

### 2.2 后续增强（非阻塞）

- ~~**RBAC 策略内存化（后续实现…）**~~ **已落地（见 §4.31 / `AUDIT-GAPS.md` P1-1~P1-4）**：Enforcer 已接入 gRPC `ValidateToken`；启动预热、5 分钟版本对账、MQ `policy.changed` 按 version 短路均已实现。用户状态（`UserActive`）仍走 DB 直读保持即时生效，角色/策略退化为最终一致——此退化已获确认（`ARCHITECTURE.md` §6.3）。
- ~~当前 access token 未携带 `sid`/`jti`，access token 级别的即时撤销需要后续再做。~~ **已完成，见 §2.3**（2026-11-28）。
- ~~生产跨机房部署时把 `insecure` 换成 mTLS；当前默认内网明文。~~ **已完成，见 §2.4**（2026-11-28）。
- ~~gRPC 客户端为懒连接，后续可加健康检查与重试/熔断。~~ **已完成，见 §2.4**（2026-11-28）。

### 2.3 已完成：access token 即时撤销（2026-11-28）

- **Token claims**：`jti`（每枚 token 唯一，签发时由 `KeyManager.Sign` 自动生成）与 `sid`（关联 SSO Session，`/authorize` 从会话 Cookie 透传到授权码，再注入 access/ID token；Refresh 链路同样保留 sid）。`VerifyToken(ctx, token)` 在验签与 exp 检查后查询撤销状态，新增 `ErrTokenRevoked` / `ErrRevocationUnavailable`。
- **撤销状态**：`apps/auth-service/internal/oidc/revocation.go` 定义 `RevocationStore`（Redis + Memory 实现），键为 `iam:token-revoked:jti:{jti}`（单点撤销，TTL 覆盖 exp）、`iam:token-revoked:sid:{tenant}:{sid}` 与 `iam:token-revoked:user:{tenant}:{user}`（保存撤销时间点，TTL 1 小时）。验证时按 `iat <= 撤销时间点` 判定，因此撤销前签发的 token 立即失效，撤销后重新登录的 token 不受影响。Redis 故障时 fail closed（`STATE_UNAVAILABLE`）。
- **触发点**：
  - `POST /api/v1/sso/logout`：按 Cookie 解析会话用户，撤销 sid + user；同时新增身份校验——只认有效 SSO Cookie 或有效 Bearer Token，`X-User-ID` 必须与之一致，避免伪造头把他人下线。
  - `POST /oauth2/revoke`（discovery 新增 `revocation_endpoint`）：RFC 7009 风格，按 token claims 撤销 jti/sid/user，失效或无效 token 幂等返回成功。
  - 管理面停用 / 删除 / 改密（含 SCIM ResetPassword）：管理 REST 与 SCIM 共用同一 `UserService` 实例。**撤销已改为 revoke-before-write 且经 `credentialrevocation.Revoke`（§4.21，2026-11-29）**：四个动作（suspended/deleted/password_changed/password_reset）在 repo 写库前先撤，失败返回 503 且状态/密码不改；旧的 `UserService.publish` 里 warn-only 的撤销分支已删除。底层仍经 gRPC `RevokeUserTokens` 调 auth-service 写 user 撤销标记。
- **gRPC**：`AuthService` 新增 `RevokeUserTokens(tenant_id, user_id)`；`ValidateToken` 对撤销 token 返回 `TOKEN_REVOKED`，撤销存储不可用返回 `STATE_UNAVAILABLE`。
- **测试**：jti 唯一性、jti 单点撤销、sid/user 时间点语义（撤销后新 token 仍可用）、Redis 集成（env `TEST_REDIS_ADDR`）、`/oauth2/revoke` 端点、登出撤销（无 X-User-ID）、伪造 X-User-ID 拒绝、gRPC 错误码映射与 RevokeUserTokens、admin UserService 撤销调用。全 10 个 Go 模块 build/vet/test 与 `pnpm typecheck/build` 通过。

### 2.4 已完成：gRPC mTLS、健康检查与容错（2026-11-28）

- **传输安全**：`grpcserver.ServerCredentials` / `auth.ClientCredentials` 按 env 构造凭据；未配置时退回内网明文（完全向后兼容）。服务端 `AUTH_GRPC_TLS_CERT_FILE` / `AUTH_GRPC_TLS_KEY_FILE` / `AUTH_GRPC_TLS_CLIENT_CA_FILE`（CA 非空即 mTLS），客户端 `ADMIN_AUTH_GRPC_TLS_{CERT,KEY,CA}_FILE` / `ADMIN_AUTH_GRPC_TLS_SERVER_NAME`。TLS 最小版本 1.2。
- **健康检查**：auth-service 注册标准 `grpc.health.v1.Health`，优雅退出前切 `NOT_SERVING`；admin 侧 `AUTH_GRPC_HEALTH_CHECK=true` 时启动期一次性检查（失败只 warn，不阻塞启动），超时 `AUTH_GRPC_HEALTH_TIMEOUT_MS`。
- **容错**：`internal/auth.ResilientClient` 包装 AuthServiceClient，仅对 `Unavailable` / `ResourceExhausted` 重试（默认 `AUTH_GRPC_RETRY_MAX=2`，退避 `AUTH_GRPC_RETRY_BACKOFF_MS`），业务拒绝（`valid=false`）绝不重试；三态熔断连续失败达 `AUTH_GRPC_CIRCUIT_FAILURE_THRESHOLD` 后快速失败，冷却 `AUTH_GRPC_CIRCUIT_COOLDOWN_MS` 后放行一次探测。HTTP 仍按既有约定返回 401 `AUTH_UNAVAILABLE`。
- **Helm**：`values.yaml` 与 ConfigMap 增加对应配置键；证书文件需由外部挂载提供。
- **测试**：凭据半配置/CA 校验、重试耗尽与非瞬时错误不重试、熔断三态与探测、ctx 取消；全量回归通过。

---

## 三、已完成：模块 7 托管页面前端（2026-11-28）

### 3.1 设计定稿

Apple 风格：左侧柔和渐变品牌区，右侧 320px 窄表单卡片；系统字族（`-apple-system / SF Pro Display / PingFang SC`），大圆角、克制留白。**所有页面强制支持 light / dark 双主题**，默认跟随系统，右上角可切换并记忆。

- Light：画布 `#F5F5F7`、卡片 `#FFFFFF`、文字 `#1D1D1F`、渐变 `#DDEBFF → #E9E4FF → #FFE3D6`。
- Dark：画布 `#0E0E10`、卡片 `#1C1C1E`、文字 `#F5F5F7`、渐变 `#1B2A44 → #2E2340 → 品牌色` + 深色遮罩；主按钮反白。
- 白标范围：**Logo、产品名、渐变末端色、版权文案**；租户改色只影响渐变末端，布局与对比度基线不可定制。

### 3.2 已落地

- `packages/ui`：`ThemeMode / BrandTheme` 类型、`applyTheme()` CSS 变量注入、`watchSystemTheme()`。`packages/sdk-js`：品牌/配置读取、登录/注册/SSO/验证码 API、OIDC PKCE 授权 URL。
- `apps/pages-web`：登录、注册、忘记密码、MFA 四个页面；`BrandShell` 品牌壳；`Captcha` 组件同时支持字符图与点选行为图（含坐标读数、键盘输入无障碍模式、换一张），移动端品牌区折叠为顶部块。
- 后端配套：`GET /api/v1/public/tenants/{tenant}/branding`、`GET /api/v1/public/tenants/{tenant}/config`；登录端点支持 `captcha_mode / captcha_x / captcha_y`，接入 `BehaviorGenerator.Verify`。
- ~~占位端点：`POST /api/v1/auth/forgot-password` 当前只返回统一成功文案（未接邮件 Provider）；`POST /api/v1/auth/mfa/verify` 明确返回“尚未接入”，避免前端 404。~~ **已完成，见 §3.4 / §3.5**（2026-11-29）。
- `pnpm-workspace.yaml` 允许 esbuild 构建脚本；`vite.config.ts` 把 `/api`、`/oauth2`、`/.well-known` 代理到 auth-service `:8080`。

### 3.3 验证

`pnpm typecheck` / `pnpm build` 全通过；真实浏览器截图验证 light/dark、桌面/移动、字符/点选验证码均正常。行为验证码的 base64 图片已做 `data:` 前缀归一化（go-captcha 返回的是裸 base64）。

### 3.4 已完成：找回密码全链路（2026-11-29）

补齐原占位端点 `POST /api/v1/auth/forgot-password`，并新增 `POST /api/v1/auth/reset-password`：

- **一次性令牌**：`apps/auth-service/internal/passwordreset/{store,service}.go`。32 字节随机令牌仅以 SHA-256 摘要入 Redis（key `iam:password-reset:{tenant}:{hash}`），TTL 15 分钟（符合 §16.3）。**原子消费已统一到 `onetime.Credential`（§4.21，2026-11-29）**：`Take` 返回 Consumed/NotFound/Conflict/Unavailable 四态，存储不可用返回 503 而非静默放行；旧的各领域自写 `GetDel` 与 `MemoryStore` 已移除。
- **防账号枚举**：`RequestReset` 对不存在 / 停用 / 无邮箱账号一律静默返回成功；发信失败也不向客户端暴露账号存在性。
- **发信**：auth-service 装配 `mail.Mailer`——env `SMTP_HOST` 非空时用 `SMTPMailer`（`SMTP_PORT` / `SMTP_USER` / `SMTP_PASSWORD` / `SMTP_FROM` / `SMTP_TLS`），否则 `NoopMailer`。重置链接指向 `{PAGES_BASE_URL}/reset-password?tenant_id=…&token=…`（默认 `http://localhost:5173`）。
- **改密与即时失效**：`Reset` 按租户 `PasswordPolicy` 校验强度（复用 `usecase.ValidatePassword`），bcrypt cost 12 写回 `users.password_hash`（`GormUserStore.UpdatePasswordHash`，每次重建 scoped 句柄避免 WHERE 污染）。**顺序已改为 revoke-before-write（§4.21，2026-11-29）**：写库前先 `credentialrevocation.Revoke(Scope{ReasonPasswordReset})`，撤销失败返回 503 且密码不改；旧的「写库后 `_ = RevokeUser` + `_ = DeleteUserSessions` 吞错」已删除。此前签发的所有 token / 会话立即失效。
- **前端**：`packages/sdk-js` 新增 `resetPassword(token, password)`；`pages-web` 新增 `/reset-password` 页（token 缺失提示、两次密码一致性校验、成功后回登录），补齐 zh-CN / en-US 文案。
- **测试**：Service 层（发信 / 防枚举 / 令牌一次性 / 弱密码拒绝 / 改密撤销）、handler 层（端点 200 / 租户头校验 / 全链路改密），全 10 个 Go 模块 build/vet/test 与 `pnpm typecheck/build` 通过。
- **限制**：未做真实 SMTP 账号发信验证（无凭据）；令牌存 Redis，Redis 故障时请求返回错误（fail closed）。

### 3.5 已完成：MFA 全链路校验（2026-11-29）

补齐原占位端点 `POST /api/v1/auth/mfa/verify`，并新增 `POST /api/v1/auth/mfa/enroll`：

- **生产密钥存储**：`apps/auth-service/internal/mfa/redis_secret_store.go` 实现 `SecretStore`（key `iam:mfa:{tenant}:{user}`，长期有效），`Delete` 供解绑。**恢复码消费已改为每码一 key + `onetime.Credential`（§4.21，2026-11-29）**：key `iam:mfa:{tenant}:{user}:rc:{gen}:{Digest(code)}`，TTL 90 天；旧的 `WATCH` + 3 重试且耗尽返回 `false,nil`（把冲突伪装成"码不存在"）已删除，冲突/不可用现在返回精确 503。这是 breaking storage change（开发期可接受）。
- **主体解析**：`handler.NewMFASubject(sso.Store)` 要求有效 SSO Cookie（`iam_sso`）+ `X-Tenant-ID`，信任级别与 WebAuthn `currentUser` 一致；伪造/缺失会话返回 401。
- **端点**：`verify` 校验 TOTP（pquerna/otp，±30s）或一次性恢复码，错误码映射 `ErrNotEnrolled`→404、`ErrInvalidCode`→400；`enroll` 为已登录用户生成密钥 + `otpauth://` provisioning URI + 8 个恢复码。`Router.SetMFA(manager, subject)` 注入，未注入时仍明确提示未接入（向后兼容旧测试）。
- **前端**：`sdk-js` 的 `verifyMfa(code)` 改为只传 code（恢复码走同一 `code` 字段由后端识别），新增 `enrollMfa()` 与 `MfaEnrollment` 类型；MFA 页无需改动即可用。
- **装配与测试**：`main.go` 创建 `mfa.NewManager(issuer, mfa.NewRedisSecretStore(rdb))` 并注入；handler 接线测试覆盖 SSO 会话 → 绑定 → 生成真实 TOTP → 校验通过 → 错误码拒绝 → 无会话 401。全量回归通过。
- **范围说明**：本次接入的是「已登录态二次校验 / 绑定」（step-up 语义），不改变登录主链路；登录时强制 MFA 的挑战态（`needs_mfa` + pending challenge）**前端状态机已就绪**，且 **2026-11-29 后端协议已定稿并端到端打通**（见 §4.22「needs_mfa 端到端已打通」）：`AuthUsecase.Login`/`ssoLogin` 返回 `NEEDS_MFA` 401 + `mfa_token`，`verify` 接受 `mfa_token` 并原子消费、建立 SSO Session，`sdk-react` adapter 已贯通。前端状态机与六页零改动。

---

## 四、历史演进记录（2026-11-28 ~ 11-29）

> **阅读指引**：本节按时间顺序记录已完成工作。**当前实现状态看代码，设计看 `ARCHITECTURE.md`，未完成项看 `AUDIT-GAPS.md`。** 标注"被取代"的章节（§4.15 部分、§4.29、§4.30 部分）仅作决策演进记录，不代表当前实现。

**当前有效能力速览**（截至 2026-11-29）：

| 域 | 当前实现 | 演进章节 |
|---|---|---|
| 认证 / SSO | OIDC 授权码 + PKCE、Refresh 轮换+重放检测、SSO 静默认证、账密/MFA/Passkey/联邦登录 | §3.x、§4.7/4.8/4.21/4.23 |
| 鉴权入口 | auth-service 单跳 `Authorize`，admin `WithAuth` + `ContextChecker`；策略快照 + MQ 失效 + 30s TTL | §4.30/§4.31（§4.12/4.15/4.29 旧实现已被取代） |
| 租户准入 | 地域判定 + 新鲜度 + fail-closed，空租户 400 | §4.20/§4.24/§4.28 |
| 管理 CRUD | 租户/组织/用户/品牌/IdP/SCIM/审计读 + 角色/权限/绑定 13 个写端点（P2-5 已闭环） | §4.19、`AUDIT-GAPS.md` P2-5 |
| 前端 | console-web 写事务 + 31 action；pages-web 托管页 + 503 显式态 | §3.x、§4.22/§4.28 |
| 启动引导 | `IAM_SEED_FILE` 幂等 JSON 种子（superadmin/org/role/binding） | §4.31 |

**已知缺口**：P0 三项、P1 六项、P2 大部分已于 2026-11-29 落地（详见 `AUDIT-GAPS.md` 各项状态）。**唯一明确延后项**：Back-Channel Logout（§1.4 / `AUDIT-GAPS.md` P2-1 剩余）。其余尚未实现的端点级缺口见 §4.19 缺口清单，跟踪仍以 `AUDIT-GAPS.md` 为准。

### 4.1 已完成：组织树权限继承（2026-11-28）

- `packages/go/rbac/enforcer.go` 增加 `CheckInOrg(ctx, tenantID, subject, orgID, resource, action)` 与 `RolesForSubjectInOrg`；原 `Check` 保持租户级语义不变。
- 作用域判定：租户级绑定全组织生效；组织级绑定在绑定组织本身始终生效；`RoleBinding.Inherit=true` 时用组织物化路径判定目标组织是后代才继承；兄弟/祖先方向不生效，无路径信息时 fail closed。
- 角色继承：可选 `RoleHierarchyStore`（子角色→父角色）经 Casbin `g` 关系生效，带 visited 集合防环。
- 可选接口 `OrgTreeStore` / `RoleHierarchyStore` 由 `PolicyStore` 按需实现，未实现时退化为仅精确组织绑定；策略快照按「租户 + 组织作用域」缓存，`Invalidate(tenant)` 清除全部作用域。
- `org_inheritance_test.go` 新增 11 个测试：精确绑定、向下继承、不继承不外泄、跨分支拒绝、租户级全组织、角色层级、租户/组织作用域隔离、无路径 fail closed、失效重载、继承环终止。10 个 Go 模块 build/vet/test 全量通过。
- ~~**未覆盖**：尚无生产用 GORM `PolicyStore` 适配器，也未接入 HTTP 中间件。~~ **已完成，见 §4.12**（2026-11-28）。

### 4.2 已完成：审计中心 / Webhook 消费端 worker（2026-11-28）

- `apps/worker/internal/consumer/`：`Dispatcher` 按事件类型分发；审计事件落 `audit_logs`（SHA-256 哈希链、租户上下文强制隔离、`event_id` 幂等键），通知事件调用 Mailer（邮件），Webhook 事件做 HMAC-SHA256 签名 POST（`X-IAM-Signature` / `X-IAM-Timestamp` / `X-IAM-Event`），失败按指数退避重试。
- GORM 实现：`GormAuditSink`、`GormWebhookStore`（只读 `status=active` 订阅，支持 `*` 与 `audit.*` 前缀事件匹配）。审计事件落库后自动向该租户已启用 Webhook 扇出。
- `packages/go/platform/mq/memory.go`：新增进程内 `MemoryQueue`（发布/订阅、优雅退出、缓冲满报错），供本地与测试使用；跨进程投递见 §4.4 的 RabbitMQ/Kafka 适配器。
- `apps/worker/cmd/worker/main.go` 从骨架改为真实 worker：env `DB_DRIVER` / `DB_DSN` / `SMTP_*` / `WEBHOOK_ATTEMPTS` / `WEBHOOK_BACKOFF_MS`，订阅 `audit` / `notification` / `webhook` 三个主题，收到 SIGINT/SIGTERM 优雅退出。
- 新增迁移 `migrations/{postgres,mysql}/000002_audit_event_id.{up,down}.sql`：给 `audit_logs` 加 `event_id` 与 `(tenant_id, event_id)` 唯一索引；`domain.AuditLog` 同步新增字段。
- 测试：哈希链、幂等键模型、Webhook 签名/重试/过滤/取消、事件分发与内存队列订阅闭环；全 workspace build/vet/test 通过。`000002` 迁移在 PG18 与 MySQL 26.10 上均实测升级 + 回滚成功（临时库）。
- **已知限制**：内存队列只在单进程可见；跨进程请使用 `MQ_DRIVER=rabbitmq|kafka`（见 §4.4）。

### 4.3 已完成：阿里云短信 Provider（2026-11-28）

- `packages/go/platform/sms`：`Sender` 接口 + `NoopSender` + `AliyunSender`。阿里云短信用 RPC 签名 v1.1 直连 `SendSms`（HMAC-SHA1、公网端点 `https://dysmsapi.aliyuncs.com`，可用 `ALIYUN_SMS_ENDPOINT` 覆盖）；校验 `Code=OK`，非 2xx/业务错误均返回错误。无新增 SDK 依赖。
- `notify.Notifier` 新增 `NewNotifierWithSMS` / `SetSMSSender`，`sendDirect` 支持 `channel=sms`；统一映射 `ToSMSMessage`：`To`=手机号、`Template`=模板 Code、`Data.sign_name`=签名、`Data.params`=模板变量 JSON。
- worker `Dispatcher` 用 `sms.Sender` 处理 sms 通知；`main.go` 按 `ALIYUN_SMS_ACCESS_KEY_ID` / `ALIYUN_SMS_ACCESS_KEY_SECRET` / `ALIYUN_SMS_REGION_ID` / `ALIYUN_SMS_SIGN_NAME` / `ALIYUN_SMS_TEMPLATE_CODE` 构造客户端，未配置密钥时退化为 `NoopSender` 并告警。
- 测试 10 个：RPC 请求参数与签名、API 业务错误码、HTTP 错误、字段校验、签名忽略已有 Signature、Noop、Notifier 短信直发/异步、worker 短信分发、参数 JSON 错误。全 workspace build/vet/test 通过。
- **未做真实阿里云账号发信验证**（无凭据），以 httptest 覆盖协议与错误处理。

### 4.4 已完成：Kafka / RabbitMQ 队列适配（2026-11-28）

- `packages/go/platform/mq/rabbitmq.go`：基于 `rabbitmq/amqp091-go v1.17.0`。默认 exchange + routing key=topic，每个消费者组一个持久化队列 `iam:<topic>:<group>`；发布为 persistent，消费手动 ACK/NACK（handler 失败 NACK 且不重入队，毒消息直接丢弃）。
- `packages/go/platform/mq/kafka.go`：基于 `segmentio/kafka-go v0.4.51`。topic 按事件主题发布（Key=tenantID），group 为消费者组；handler 成功才 Commit，失败不提交等待重投，毒消息提交跳过。
- worker `main.go` 按 `MQ_DRIVER` 选择实现：`memory`（默认）/`rabbitmq`（`RABBITMQ_URL`）/`kafka`（`KAFKA_BROKERS`，逗号分隔）；真实驱动下 handler 返回错误触发 NACK / 不提交。
- 测试：用可注入 channel/writer/reader 接口覆盖发布参数、队列声明绑定、ACK/NACK、offset 提交语义、毒消息、关闭与校验；另提供 `RABBITMQ_URL` / `KAFKA_BROKERS` 环境变量控制的真实 broker 连通测试（默认跳过）。**真实 RabbitMQ 4.4.1 与 Kafka（容器 `elegant_hawking`）均已实测发布/消费通过**；据此修复了默认 exchange 不能绑定（改用 `iam.events` direct exchange）和 Kafka 主题自动创建配置（`AllowAutoTopicCreation=true`，仍需 broker 侧允许或预建主题）。
- 全 workspace build/vet/test 通过。

### 4.5 已完成：Dockerfile 与私有化 Helm 包（2026-11-28）

- `deploy/docker/`：5 个多阶段 Dockerfile（`auth` / `admin` / `worker` / `pages` / `migrate`）+ `nginx-pages.conf` + `migrate.sh`；Go builder 默认 `GOPROXY=https://goproxy.cn,direct`（可用 build-arg 覆盖），运行镜像非 root。5 个镜像已实机构建成功：`iam/{auth-service,admin-apiserver,worker,pages-web,migrate}:dev`。
- `migrate.sh` 按版本顺序执行 `migrations/*/*.up.sql`，用 `schema_migrations` 表记录已执行版本；实测对 PG18 连跑两次，第二次全部 skip，幂等有效。
- `deploy/helm/iam/`：单 Chart（非 umbrella）。`values.yaml` + `values-private.yaml` / `values-saas.yaml` + `values.schema.json`；模板覆盖 ConfigMap、Secret、ServiceAccount、4 个 Deployment、3 个 Service、Ingress、HPA、迁移 Job、NOTES。迁移 Job 默认 `migration.enabled=false`，开启后以 pre-install/pre-upgrade hook 执行。
- Helm 校验：`helm lint` 通过；默认渲染 10 个资源，私有化 profile + ingress/hpa/migration 渲染 14 个资源，SaaS profile + `secrets.create=false` 渲染正常。
- 基础镜像通过 DaoCloud 镜像源拉取后 tag 成本地名；生产环境可把 Dockerfile 的 `GO_IMAGE`/`RUNTIME_IMAGE`/`NODE_IMAGE`/`NGINX_IMAGE` build-arg 指向私有仓库。

### 4.6 已完成：MySQL 业务 CRUD 实机验证（2026-11-28）

- `apps/admin-apiserver/internal/repository/mysql_integration_test.go`：env `TEST_MYSQL_DSN` 控制的集成测试，在已执行双方言迁移的 MySQL 临时库上覆盖 Tenant/Org/User 仓储的创建、按 ID/Code/双标识查询、列表、更新、软删除、组织物化路径与重写、用户-组织关联、跨租户隔离、时间字段解析。
- 实测命令：`TEST_MYSQL_DSN='root:iam_dev@tcp(127.0.0.1:3306)/iam_crudtest?parseTime=true' go test ./apps/admin-apiserver/internal/repository -run TestMySQLRepositoryCRUD`。临时库执行后已清理。
- 验证中发现并修复两个真实适配问题：
  1. `GormOrgRepository.ListDescendants` 原先不含自身，与内存仓储/GORM 其他路径语义不一致，已统一为含自身；
  2. `GormUserRepository.ListByOrg` 在 JOIN `user_orgs` 后 `tenant_id` 未限定产生 `Error 1052`，改为显式 `ResolveTenant` + `users.tenant_id` 限定。
- 至此 HANDOFF §4 待办清单全部完成；后续范围见 ARCHITECTURE §14 的 M3（SAML/CAS/LDAP/社交 IdP、SCIM 等）。

### 4.7 已完成：WebAuthn / Passkey（2026-11-28）

- **依赖**：`github.com/go-webauthn/webauthn v0.18.2`（注册/断言协议校验，attestation 默认 `none`），仅新增到 `apps/auth-service` 模块。
- **数据模型**：`domain.WebAuthnCredential`（固定表名 `webauthn_credentials`，避免 GORM 拆成 `web_authn_credentials`），新增双方言迁移 `000003_webauthn_credentials.{up,down}.sql`：`credential_id` 唯一索引 `(tenant_id, credential_id)` + 用户索引，公钥/attestation 以 JSON 存 `data`，`sign_count`/`last_used_at` 单列。PG18 与 MySQL 26.10 临时库实测升级 + 回滚通过。
- **服务端**：`apps/auth-service/internal/webauthn`：
  - `Manager` 编排注册/登录仪式；`SessionStore` 用 Redis `GETDEL` 一次性消费仪式数据（TTL 5 分钟），按 `tenant + ceremony + id` 隔离，禁止跨租户/跨仪式复用；`CredentialStore` 经 `db.Store.Scoped` 强制租户隔离。
  - 注册：`POST /api/v1/webauthn/register/begin|finish`，**要求有效 SSO Session**，Finish 校验 session.UserID 与当前用户一致、attestation 与 challenge，成功后写凭据并置 `users.mfa_enabled=true`。
  - 登录：`POST /api/v1/webauthn/login/begin|finish`，按标识查用户，校验断言签名并更新 `sign_count`，成功后创建 SSO Session 并下发 `iam_sso` Cookie（与账密 SSO 登录一致，租户 `SSOEnabled` 关闭时 403）。
  - 管理：`GET /api/v1/webauthn/credentials`、`DELETE /api/v1/webauthn/credentials/:id`（路径 ID 为 base64url 凭据 ID）。端点经 `CombinedRouter.SetWebAuthn` 挂载。
  - RP 配置：`WEBAUTHN_RP_ID` / `WEBAUTHN_RP_DISPLAY_NAME` / `WEBAUTHN_RP_ORIGINS`（逗号分隔），默认从 `AUTH_ISSUER` 推导；生产跨域部署必须显式配置 origins。
- **前端**：`packages/sdk-js` 新增 `webAuthnRegisterBegin/Finish`、`webAuthnLoginBegin/Finish`、凭据列表/删除，以及 `createPasskey()` / `getPasskey()`（base64url ↔ ArrayBuffer 转换）；`apps/pages-web` 新增 `/passkey` 页面（Passkey 登录、绑定、移除），登录页提供入口。所有请求带 `credentials: include` 以携带 SSO Cookie。
- **测试**：新增 8 个函数——虚拟 ES256 认证器完成真实注册 + 断言 roundtrip、错误 challenge 拒绝、仪式 session 一次性/跨租户与跨仪式隔离、停用用户拒绝、HTTP 端点鉴权与校验、CombinedRouter 分发、PG/MySQL 真实 GORM 仓储（env `TEST_PG_DSN` + `TEST_DB_DRIVER`，默认跳过）。真实仓储测试发现并修复了 GORM 表名复数化问题。全 10 个 Go 模块 build/vet/test 通过，`pnpm typecheck` / `pnpm build` 通过。
- **限制**：凭据注册依赖已登录 SSO Session（不提供 Shamir 式首次免密注册）；`clone_warning` 未持久化。

### 4.8 已完成：外部 IdP 联邦 + SCIM 2.0（2026-11-28，M3 收尾）

> 概念区分：**CAS / SAML / 社交 IdP（OIDC、GitHub OAuth）** 是登录认证联邦；**LDAP** 是目录查询 + Bind 认证；**SCIM 2.0** 不是认证协议，而是用户/组的身份供应（provisioning）协议，用 Bearer Token 调 REST 做创建、停用、删除。

- **依赖选型**：`github.com/crewjam/saml v0.6.3`（SAML 2.0 SP）、`github.com/go-ldap/ldap/v3 v3.4.15`、`github.com/go-cas/cas`（CAS 2.0 票据响应解析）、`golang.org/x/oauth2`（GitHub OAuth2）。OIDC 社交登录复用 `packages/go/sdk`（zitadel discovery + PKCE + 新增 `Userinfo`）。
- **数据模型**：新增 `identity_providers` / `scim_tokens` 表与双方言 `000004_federation_scim.{up,down}.sql`；PG18 与 MySQL 26.10 临时库实测升级 + 回滚通过。注意 MySQL 中 `key` 是保留字，迁移已用反引号。
- **联邦认证（auth-service）**：`internal/federation` 提供统一 `Provider` 适配器与 `Service`：
  - `oidc`：标准 OIDC 社交登录（Google/Keycloak/企业微信等），PKCE + nonce，userinfo → Claim 映射。
  - `github`：OAuth2 授权码流程，`/user` + `/user/emails` 读取身份（可用 `api_url/auth_url/token_url` 覆盖便于测试）。
  - `saml`：SP 自动发起 Redirect 绑定认证，POST ACS 解析签名断言并提取 NameID/属性；`/saml/{key}/metadata` 输出 SP 元数据。SP 密钥支持 `SAML_SP_CERT_FILE` / `SAML_SP_KEY_FILE`，未配置时启动时生成临时密钥（重启后元数据变化）。
  - `cas`：CAS 2.0 `/login` 跳转 + `/serviceValidate` 验票，state 附在 service URL 上防 CSRF。
  - `ldap`：POST 用户名/密码，service bind + 过滤搜索 + 用户 DN Bind，过滤器用 `ldap.EscapeFilter` 防注入。
  - 统一 `FederatedIdentity` → `UserResolver`：`identities(tenant_id, provider, external_id)` 命中即登录；可按邮箱关联已有账号；`jit_provisioning` 开启时自动建号（随机强密码、bcrypt cost 12）。回调成功后创建 SSO Session + `iam_sso` Cookie；`return_to` 仅允许站内相对路径或同源 URL。
- **端点**：`GET /api/v1/federation/providers`、`GET /api/v1/federation/:key/login`、`POST /api/v1/federation/:key/login`（LDAP）、`GET /api/v1/federation/:key/callback`、`GET /saml/:key/metadata`、`POST /saml/:key/acs`。
- **管理配置（admin-apiserver）**：`POST/GET/PUT/DELETE /api/v1/identity-providers[/{key}]`（按类型校验配置），`POST/GET/DELETE /api/v1/scim-tokens[/{id}]`（明文 Token 仅创建时返回一次，库里只存 SHA-256 与前缀）。
- **SCIM 2.0（admin-apiserver）**：`internal/scim` 独立路由 `/scim/v2/*`，Bearer Token 鉴权并从 Token 解析租户（不经 gRPC 管理鉴权）；实现 `ServiceProviderConfig` / `ResourceTypes` / `Schemas`、`Users` 的创建/查询(filter `userName eq` / `emails.value eq`)/PATCH(active、password、displayName、email、phone)/删除、`Groups`（映射组织）的创建/查询/成员增删/删除。用户停用映射为 `suspended`。
- **配置加密**：`packages/go/platform/secret` 用 AES-256-GCM 加密 `identity_providers.config`，密钥来自 `IDP_ENCRYPTION_KEY`（32 字节 base64 或任意口令经 SHA-256 派生）；管理面写入/读取时透明加解密，认证面读取时解密，旧明文配置兼容。未设置密钥时保持明文（本地开发）。
- **验证**：OIDC/CAS httptest 全链路、SAML 元数据与重定向、state 一次性、开放重定向防护、SCIM 用户/组生命周期与鉴权均通过；PG 实测 JIT 建号/绑定与 SCIM Token 仓储；真实 admin-apiserver + PG 端到端实测 SCIM 创建(201)→过滤→停用(200)→删除(204)。
  - **新增测试层**：HTTP 路由单测（联邦 handler / CombinedRouter / IdP 管理端点 / SCIM 独立路由）、AES-GCM 加解密单测、Redis 一次性 state/session 集成测试、MySQL 联邦 JIT 与 SCIM Token 仓储集成测试。
  - **E2E（env 控制）**：`test-e2e` / `bash scripts/e2e-m3.sh` 运行三项 E2E——真实 PG+Redis 下 WebAuthn 注册/断言/签名计数器、OIDC 联邦登录+JIT 建号+SSO Session、SCIM 用户密码重置/停用/组生命周期。脚本已实测三项通过。
  - 全 10 个 Go 模块 build/vet/test 与 `pnpm typecheck/build` 通过。
- **限制**：SAML 未实机对接外部 IdP（用库内元数据解析与签名校验）；LDAP/CAS 未连真实服务器；`IDP_ENCRYPTION_KEY` 轮换后需重新写入已有 Provider 配置。SCIM 的 Group→组织映射与 `bulk/sort/etag` 限制已在 §4.10 标准化改造中解决（`sort`/`bulk` 仍明确不支持）。

### 4.9 下一轮待办（历史记录）

本节原为 2026-11-28 的待办规划，两项均已完成：**微信/支付宝社交登录 Provider** 落地见 §4.11，**标准 SCIM 2.0** 落地见 §4.10。规划细节已并入对应完成章节，此处不再重复。

### 4.10 已完成：标准 SCIM 2.0（RFC 7643/7644，2026-11-28）

- **数据模型**：`packages/go/domain/scim.go` 新增 `SCIMUserExt`（用户 externalId + version）、`SCIMGroup`、`SCIMGroupMember`（`member_type=User|Group` 支持嵌套组）。用户的身份字段仍以 `users` 为真相源，SCIM 专属元数据独立存储。
- **迁移**：双方言 `000005_scim_standard.{up,down}.sql` 建 `scim_groups` / `scim_group_members` / `scim_user_ext`；`scim_user_ext.user_id` 带 `ON DELETE CASCADE`（用户被硬删时自动清理扩展行）；externalId 租户内唯一。PG18 与 MySQL 26.10 临时库实测 000001~000005 全量 up → 000005 down → 再 up 均通过。
- **路由拆分**：原单文件 `internal/scim/router.go`（585 行）拆为 `router.go`（Router/鉴权/路由/资源类型）、`errors.go`（RFC 7644 §3.12 标准错误 + ETag/If-Match）、`filter.go`（filter 解析 + 投影 + 分页）、`schema.go`（发现端点）、`users.go`、`groups.go`。新增 `PUT /Users/:id`、`PUT /Groups/:id`、`/Me`（Token 无用户主体 → 404 `noTarget`）、`/Bulk`（501，SPC 声明不支持）。
- **协议对齐**：`meta{created,lastModified,version}` + `ETag` 响应头；If-Match 不匹配返回 412 `invalidVers`；filter 支持 `eq/ne/co/sw/ew/pr` 与 `and/or`、括号、URN 前缀属性、点路径；`attributes/excludedAttributes` 投影（schemas/id/externalId/meta 始终返回）；标准错误带 `scimType`；`SPC` 如实声明 `patch/filter/changePassword/etag=true`、`bulk/sort=false`；`Schemas` 列出 User/Group 完整核心属性与子属性。
- **Groups 存储**：不再映射到 `orgs`，改为独立 `scim_groups` 表；members 输出 `value/$ref/type/display`，`type` 为 `User`/`Group`；PATCH 支持 `displayName`、`externalId`、`members`、`members[value eq "..."]` 的 add/remove/replace；禁止自引用，删除组时清理其持有与被引用的成员关系。
- **仓储**：`internal/repository/scim_repository.go` 提供 `SCIMGroupRepository` / `SCIMUserExtRepository` 的 GORM 实现（全部经 `Store.Scoped` 租户隔离，externalId 唯一冲突返回 `ErrDuplicateCode`），`memory_scim_repository.go` 提供单测实现。
- **实机验证发现的缺陷并修复**：
  1. GORM 链式句柄污染：`Model(&SCIMGroup{})` 后复用同一 `scoped` 删除成员，生成了 `DELETE FROM scim_groups ... group_id = ?`；改为重新获取 scoped 句柄（与 §2 的 `RolesForUser` 同类问题）。
  2. 用户硬删被 `scim_user_ext` 外键阻止：迁移改为 `ON DELETE CASCADE`。
- **测试**：新增 5 个标准 HTTP 测试（资源完整 meta、filter/投影、PUT+If-Match、嵌套组与成员 PATCH、错误与发现端点）、PG/MySQL 双方言仓储集成测试（env `TEST_PG_DSN` / `TEST_DB_DRIVER`）、E2E 增加 RFC 7644 断言（externalId、`$ref/type`、PUT 版本递增、externalId filter）。全 10 个 Go 模块 build/vet/test 通过；`scripts/e2e-m3.sh` 的 SCIM 用例在真实 PG 上通过。
- ~~**限制**：`sort`/`bulk` 未实现；`User.groups` 未填充；核心属性未落表；未实现 `If-None-Match` 与 `not`；Token 不绑定主体。~~ **除 bulk 按 RFC 7644 §3.7 明确声明不支持外，其余均已完成，见 §4.13**（2026-11-28）。

### 4.11 已完成：微信 / 支付宝社交登录 Provider（2026-11-28）

- **Provider**：`apps/auth-service/internal/federation/social_cn.go` 实现 `wechat_mp`（公众号 `snsapi_userinfo`）、`wechat_web`（开放平台扫码 `snsapi_login`）、`alipay`（网站登录）三种适配器；仅在 `service.go` 注册适配器，state 一次性、JIT 建号、`identities` 绑定与 SSO Session 全部复用现有 Service，无需新迁移。
- **依赖取舍**：支付宝用 `github.com/smartwalle/alipay/v3 v3.2.31`，RSA2 请求签名与响应验签均由 SDK 完成（必须配置支付宝公钥或公钥证书）；微信未引入 `silenceper/wechat/v2`——其授权/API 端点硬编码、`SetHTTPClient` 与 logrus 初始化均为全局状态，无法做多租户 httptest，而该流程本身是简单 REST，改由标准库 `net/http` 实现，支持 `auth_url` / `api_base_url` 覆盖以便测试与私有化部署。
- **配置**：`packages/go/domain/federation.go` 新增 `WeChatMPIdPConfig` / `WeChatWebIdPConfig` / `AlipayIdPConfig`（app_id、secret、scope、sandbox、支付宝私钥/公钥/证书路径等）；`admin-apiserver/internal/handler/federation_config.go` 的 `validateProvider` 增加三类必填校验；配置仍经 `IDP_ENCRYPTION_KEY` 加密。
- **身份映射**：微信优先 `unionid`，无则 `openid`（应用维度由 provider key 提供），userinfo 全字段写入 claims 便于 `ClaimMapping` 映射；`snsapi_base` 跳过 userinfo。支付宝以 `user_id` 为 subject，均可通过 `ClaimMapping.Subject` 覆盖。
- **验证**：5 个 httptest 单测（三类 Begin→Callback→JIT→SSO 闭环、错误 state、微信 API 错误、支付宝签名失败拒绝）与配置校验 5 子用例通过；真实 PG+Redis E2E `TestE2ESocialCNProvidersWithRealInfrastructure`（本地模拟授权端点 + 真实配置读取/JIT/绑定/Session）已通过；auth-service 全模块、domain 模块、admin handler 包 build/vet/test 通过。
- **限制**：未做真实微信/支付宝账号联调（无凭据）；`wechat_mp` 的 `snsapi_base` 只能拿到 openid；支付宝未配置验签公钥/证书时 SDK 会拒绝响应，属预期安全行为。

### 4.12 已完成：RBAC 生产 PolicyStore 与 HTTP 集成（2026-11-28）

- **迁移**：双方言 `000006_role_permissions.{up,down}.sql` 建 `role_permissions(tenant_id, role_id, permission_id)` 复合主键 + permission 索引；PG18 / MySQL 26.10 临时库实测 up → down → up 通过。
- **模型与仓储**：`domain.RolePermission` + `apps/admin-apiserver/internal/repository/gorm_policy_store.go` 实现 `rbac.PolicyStore` / `OrgTreeStore` / `RoleHierarchyStore`。分表查询 + 内存组装（避免 JOIN 后 `tenant_id` 歧义），角色/权限统一映射为 code；按组织物化路径继承、`Role.ParentID` 角色层级均生效。
- **HTTP 接入**：`auth.RequireOrgPermission` + `handler.WithRBAC(...)`（可选，默认不启用，不破坏既有测试）。资源取 `c.FullPath()` 路由模板，组织取 `X-Org-ID` 或路径 `:id`/`:org_id`，action 为小写 method；`superadmin` 放行，checker 报错或返回 false 都 403 fail closed。生产装配已注入 `rbac.New(GormPolicyStore)`。
- **注意**：策略快照的 TTL 与 MQ 失效已补齐，见 §4.15。无种子数据时不授权任何租户级资源（`superadmin` 仍可操作）。
- **测试**：中间件（头优先/路径回退/拒绝/错误/superadmin）、双方言仓储集成 + `CheckInOrg` 继承与角色层级断言；全量回归通过。

### 4.13 已完成：SCIM 剩余协议缺口（2026-11-28）

- **迁移**：双方言 `000007_scim_gaps.{up,down}.sql`。`users` 新增 `title/user_type/preferred_language/locale/timezone`（`profileUrl` 复用 `avatar_url`）；`scim_tokens.user_id` 可空外键 `ON DELETE SET NULL` + 索引。PG18 / MySQL 26.10 实测升级与回滚通过。
- **协议**：`sort`（`sortBy/sortOrder`，白名单 + id tie-break，SPC 改为 `supported=true`）、`not` 一元过滤（`not > and > or` 优先级）、`If-None-Match` 条件 GET（304 + ETag）。PATCH 统一递增用户/组版本，组 PATCH 只递增一次（成员变更也会反映到 ETag）。`bulk` 按 RFC 7644 §3.7 如实声明不支持，保持 501。
- **资源**：`User.groups` 由 `scim_group_members` 反查填充（只读，直接成员，不传递、不映射 orgs）；6 个 Core 属性进入 User 资源、filter、sort、PUT 整体替换与 PATCH。
- **/Me**：Token 绑定 `user_id` 后返回该用户（含 ETag 与 If-None-Match），未绑定仍 404 `noTarget`。`POST /api/v1/scim-tokens` 必须提供 `user_id` 或由已认证上下文填写，并用 `UserService.Get` 校验主体属于当前租户。
- **测试**：sort/not、If-None-Match 与 PATCH 版本变化、Core 属性回读、User.groups 只读、/Me 主体、双方言仓储与 E2E（E2E 改为自建用户/租户，迁移要求更新到 000007）。全量回归与 `bash scripts/e2e-m3.sh` 四项通过。

### 4.14 已完成：M4 细粒度 ABAC（2026-11-28）

- **条件引擎**：`packages/go/rbac/abac.go` 定义 `ABACPolicy` / `ABACPolicyStore` 与 JSON 条件树（`all/any/not` + `eq/ne/gt/gte/lt/lte/in/not_in/contains/starts_with/pr`），支持 `${path}` 运行时属性替换（如比较 `resource.owner_id` 与 `user.id`）。`CheckWithAttributes` 先做组织维度 RBAC，再叠加 ABAC：**显式 deny 优先**（高于 RBAC allow 与 ABAC allow），RBAC 已放行则直接通过，否则任一 ABAC allow 命中即放行，默认拒绝。`user.id/tenant.id/org.id/request.*` 由鉴权入参注入，调用方无法伪造。
- **存储**：双方言 `000008_abac_policies.{up,down}.sql`（PG18 / MySQL 26.10 实测 up → down → up）；`domain.ABACPolicy`；`GormABACPolicyStore` 同时实现管理面 CRUD 与 `rbac.ABACPolicyStore`，`GormPolicyStore` 也透传 ABAC 加载，使同一 Enforcer 同时看到 RBAC + ABAC 策略。策略变更时 `Invalidate(tenantID)` 清快照。
- **HTTP**：`adminauth.RequireABACPermission` + `handler.WithABAC(repo, engine)`（生产替代 `WithRBAC`，保留后者供兼容）。请求属性含 `request.path/method`、`env.remote_ip`、`resource.owner_id`（来自 `X-Resource-Owner`）与规范化请求头 `headers.*`；superadmin 放行，checker 错误/拒绝均 403 fail closed。
- **管理端点**：`POST/GET /api/v1/abac-policies`、`GET/PUT/DELETE /api/v1/abac-policies/:id`，租户级；effect 限 allow/deny，conditions 为 JSON 对象，priority 高者优先。
- **测试**：条件运算符与嵌套、deny 优先、keyMatch2 资源/动作/租户隔离、中间件属性透传与 fail-closed、管理端点 CRUD 与 Invalidate 生效、双方言仓储集成与条件 JSON 往返。全 10 个 Go 模块 build/vet/test、`pnpm typecheck/build`、`bash scripts/e2e-m3.sh` 均通过。

### 4.15 已完成：策略缓存 TTL 与 MQ 失效（2026-11-28）

- `rbac.NewWithTTL(store, ttl)` 给租户快照加过期时间（生产默认 `POLICY_CACHE_TTL_SECONDS=30`），作为 MQ 消息丢失时的兜底；`New(store)` 仍为不过期，兼容既有测试。
- `packages/go/platform/mq.Open(driver)` 统一驱动构造（memory/rabbitmq/kafka），worker 与 admin 共用；新增 topic `policy`，消费组 `ADMIN_INSTANCE_ID`（默认 `iam-admin`），与 worker 的 audit/notification/webhook 消费者隔离。
- ABAC 策略 CRUD 与组织树 Create/Update/RewritePaths/Delete 成功后发布 `mq.EventPolicyChanged`；admin 实例订阅后调用 `Enforcer.Invalidate(tenantID)`，实现多实例缓存同步。发布失败只告警，不阻断主流程。
- Helm 配置新增 `policyCacheTTLSeconds` / `adminInstanceID`。
- 测试：TTL 过期自动重载、MQ 事件触发快照失效；全量回归通过。
- **统一失效 seam（2026-11-29，架构评审 C5）—— 已被 §4.30 取代**：当时的 `SnapshotFreshness` / `StartPolicyInvalidator` 跑在 admin 进程，集中鉴权改造后已整体删除；现在由 auth-service 的 `policysnapshot` 订阅 `policy.changed` 并失效快照。保留本条仅作决策演进记录。
- **租户准入缓存失效的现状与边界**：租户配置缓存由 `internal/tenantadmission.Service` 统一持有（见 §4.20），及时性由每次 `Admit` 的 `policy_version` 对账 + 30s TTL 兜底 + `Invalidate` 主动删 key 三级保证。region 变更靠管理端递增 `policy_version` 后由对账/TTL 生效，属最终一致。captcha/public 只读路由与认证入口共用同一 `Service` 实例，底层错误语义随准入 fail-closed（第二实例/兼容层已于 §4.24 删除）。

### 4.16 已完成：M4 运营分析基础（2026-11-28）

- `GET /api/v1/analytics/overview?days=7`（租户级，范围 1~90，默认 7）：返回用户统计（总数/活跃/MFA/Passkey 用户）、身份统计（按 Provider 绑定数/活跃 SCIM Token）、审计统计（总量/成功/失败/登录成功/登录失败）、按日趋势与 Top10 操作。
- 数据全部来自本租户持久化数据：`users` / `identities` / `webauthn_credentials` / `scim_tokens` / `audit_logs`；`audit_logs.metadata.outcome` 用于区分成功/失败。无新迁移，租户由上下文注入，不信任客户端参数。
- 每次聚合单独获取带租户条件的 GORM 句柄，避免复用同一 `*gorm.DB` 导致 WHERE 条件串联（已踩坑并修复）。
- 测试：服务参数校验、HTTP 端点、PG/MySQL 双方言仓储集成（用户/身份/凭据/Token/审计混合数据与跨租户隔离）。

### 4.17 已完成：M4 企业定制基础（2026-11-28）

- `domain.AuthPolicy` 新增 `features`（租户功能开关）与 `custom_claims`（自定义 token 声明），复用 `auth_policy` JSON 列，无需新迁移；管理端 `/api/v1/tenants/:id/config` 即可配置，`Validate()` 拒绝保留声明名（iss/sub/aud/exp/iat/jti/sid/tid/roles 等）与非法 key。
- OIDC `TokenClaims.Custom` 在签发时写入 `custom` claim，access token 与 ID token 均包含；自定义声明由 `tenantadmission.Admission.CustomClaims()` 提供。~~`Flow.SetClaimsProvider` 读取失败时降级为标准 token，不阻断登录~~ **已废弃（2026-11-29，§4.20）**：签发前必须经统一准入 seam，租户配置读取失败/跨区一律拒绝签发，不再降级（消除「声明失败照签 token」的吞错路径）。
- 公开配置端点 `/api/v1/public/tenants/:tenant/config` 返回 `auth.features`，供前端按租户渐进开放功能。
- 测试：配置往返与保留字段校验、JWT 自定义声明签发/验签、Flow 注入、公开配置开关；全量回归通过。

### 4.18 已完成：M4 多区域基础（租户地域亲和，2026-11-28）

- 双方言 `000009_tenant_region.{up,down}.sql`：`tenants.region VARCHAR(32) NOT NULL DEFAULT ''` + 索引；PG18 / MySQL 26.10 实测 up → down → up。
- 管理端租户创建/更新支持 `region`（`^[a-z0-9][a-z0-9-]{0,31}$`，空表示全局可用），随租户详情返回。
- 地域判定现由 `internal/tenantadmission.Service` 统一持有（§4.20），读取当前集群地域 `AUTH_REGION`（Helm 值 `authRegion`）；租户绑定了不同地域时，`Admit` 返回 403 `FORBIDDEN: tenant region mismatch`。**该拒绝在四个认证入口统一生效且不可降级**：账密 Login/Register、找回密码 Reset、OIDC/Federation/Passkey 签发、gRPC ValidateToken。未绑定地域的租户在任意集群可用。旧的「仅 GetConfig 入口 gate」描述已被 §4.20 取代——原先 403 在 `configFor`/`CustomClaims`/reset 三处被 `err == nil` 吞掉放行的问题已修复。
- 定位：这是**地域亲和与数据驻留的代码基础**；跨区数据复制、全局流量调度与故障切换属于部署拓扑，需结合具体云厂商与合规要求另行设计。
- 测试：租户地域格式校验、PG/MySQL 双方言配置读取器跨地域拒绝与未绑定租户放行。

### 4.19 console-web 前端实现与后端缺口（2026-11-29）

**前端已完成**：`apps/console-web` 按 `docs/console-web-design.html` 落 React 实现（11 个管理页 + 加载/空/失败/无权限状态），共用 56px 顶栏 + 200px 左导航 + 作用域栏外壳，Apple token、light/dark 主题与移动端横向导航。默认使用演示数据。**2026-11-29 更新（P2-7）**：顶栏 chip 不再手工填 Bearer Token，改为 OIDC 登录入口——跳 pages-web 托管登录页，授权回调换 token（详见 `AUDIT-GAPS.md` P2-7）。真实模式下列表与已实现端点走后端，其余操作明确保留本地状态并提示后端缺口，不伪装成已持久化。

**已接线的真实端点**（Envelope `{success,data,error}` 解包，Bearer 鉴权）：`GET /api/v1/orgs`、`GET /api/v1/users`、`GET /api/v1/identity-providers`、`GET /api/v1/scim-tokens`、`GET /api/v1/analytics/overview`；写操作已接 `POST /api/v1/orgs`、`DELETE /api/v1/orgs/:id`、`POST /api/v1/users`、`PATCH /api/v1/users/:id/status`、`PUT /api/v1/users/:id/orgs`、`DELETE /api/v1/users/:id`、`PUT/DELETE /api/v1/identity-providers/:key`、`POST/DELETE /api/v1/scim-tokens`。本地开发 vite 已把 `/api` 代理到 `127.0.0.1:8081`，生产需网关同域转发 `/api/v1`。

**后端缺口（前端已用本地状态占位，按优先级）**：

> **2026-11-29 更新**：以下缺口的当前跟踪状态以 `AUDIT-GAPS.md` 为准——角色/权限端点 = P2-5（注：`role_permissions` 表已由 `000006` 建立，本条中"未建表"表述已过时）；CORS = P2-6；console-web OIDC 自举 = P2-7；审计查询仍未实现。

1. ~~**P0 角色与权限**：零端点…~~ **已闭环（2026-11-29）**：`role_permissions` 表由 `000006` 建立，角色/权限/绑定 13 个写端点落地，写后递增 `policy_version`（`AUDIT-GAPS.md` P2-5）。数据范围（如 `DEPT_AND_CHILD`）仍未实现。
2. ~~**P0 鉴权与跨域**：CORS 全仓缺失…~~ **已闭环（2026-11-29）**：共享 CORS 中间件（白名单 `CORS_ALLOWED_ORIGINS`）+ 敏感端点 Redis 限流（`AUDIT-GAPS.md` P2-6/P2-3）。console-web 已改为 OIDC 客户端（P2-7），admin 中间件仍只认 Bearer——这是有意边界，不是缺口。
3. **P1 应用与品牌**：应用 CRUD/回调管理零端点（`domain.App` 仅被 auth-service 内部读取）；品牌只有公开只读 `/api/v1/public/tenants/:tenant/branding`，缺草稿保存与发布写入端点。
4. **P1 审计查询**：缺审计日志列表/筛选/导出端点，现仅 `analytics/overview` 聚合计数；设计稿的审计表与 CSV 导出为本地实现。
5. **P1 用户增强**：`GET /api/v1/users` 无搜索/状态过滤参数；`POST /api/v1/users/:id/password` 需要旧密码，管理员无法重置；缺强制下线/活动会话查询。用户详情的角色、组织名称需前端另行拼接或后端补齐。
6. **P2 组织计数**：`GET /api/v1/orgs` 返回裸数组且无 total/成员数/子组织数/角色绑定数，设计稿作用域栏计数在真实模式下为 0。建议列表端点返回 `{items,total}` 并带聚合计数。
7. **P2 身份来源与 Webhook**：IdP 缺单条 GET、测试连接与最近使用字段；config 返回明文（ AES-256-GCM 加解密已做，但响应面需评估）；Webhook 数据模型存在但 CRUD/测试端点全缺。
8. **P2 策略字段**：`TenantConfig` 无会话策略（single/multi）、最大在线数、空闲超时、验证码模式、密码重用次数/黑名单、策略版本号；设计稿策略页表单当前为本地状态，保存未调用 `PUT /api/v1/tenants/:id/config`。
9. **P3 概览字段**：`analytics/overview` 无组织数/应用数/待处理/最近活动，前端用已有本地数据占位。

**请求体注意**：admin handler 使用 `DisallowUnknownFields()`，前端多传字段会 400；新增端点需与前端视图模型字段对齐（或在客户端做字段裁剪）。

### 4.20 已完成：租户准入深模块（架构评审 round2 候选1，2026-11-29）

**问题**：c4 把地域判定收进 `GormConfigReader.tenantAvailability` 单一 gate，但 403 由各调用方自行决定是否遵守——`auth_usecase.configFor`（`err == nil` 回退默认配置照常登录）、`passwordreset.Reset`（`e == nil` 用默认策略改密）、`oidc.CustomClaims`（忽略 err 照签 token）三处静默降级；gRPC `ValidateToken` 完全不做地域检查；写入侧改 region 不递增 `policy_version`，缓存无 TTL 兜底。§4.15 声称的「30s TTL 兜底」此前只存在于 RBAC 快照，租户配置并无。这构成「文档承诺的安全不变量在运行时不成立」。

**实现**：新增 `apps/auth-service/internal/tenantadmission` 深模块，对外唯一 seam 为 `TenantAdmission.Admit(ctx, tenantID) (*Admission, error)`，返回已备齐配置/地域/版本/claims 的 `Admission` 值对象（内部无 error 字段，调用方结构上无法读出「可降级配置」）。内部 seam `ConfigSource{Load, LoadVersion}` 有两个真实 adapter：生产 `GormTenantSource`（`db.Store.Raw` + `domain.WithSystemCall` 直读 tenants）、测试 `MemoryTenantSource`。设计全文见 `docs/tenant-admission-design.md`。

- **三级新鲜度**：每次 `Admit` 做 `policy_version` 轻量对账；30s TTL 兜底（`TENANT_ADMISSION_CACHE_TTL_SECONDS` 可配，真正落在租户配置上）；`Invalidate` 主动删 key。**地域判定在所有读取分支之后统一执行**，任一路径都不可绕过。
- **fail-closed**：租户状态不可用（DB 故障且缓存过期）返回 503 `STATE_UNAVAILABLE`，跨区返回 403 `FORBIDDEN`；两个错误都是精确 `*response.APIError`，调用方拿到 `err != nil` 必须原样上抛，禁止降级。（记录的是 c4 当时的实现：`response.Fail` 用精确类型断言；**该传输层缺陷已于 `8fd5bfd` 修复为 `errors.As`**，见 §4.25。）
- **四入口统一**：账密 Login/Register、找回密码 Reset、OIDC/Federation/Passkey 签发、gRPC `ValidateToken` 全部注入同一个 `Service` 实例；`ValidateToken` 新增 `TENANT_REGION_MISMATCH` 错误码。跨区/不可用时 Login 不查用户、Reset 不改密不撤销、OIDC 不签 token、gRPC 返回 `Valid=false`。
- **写入侧**：`admin-apiserver` 的 `tenant_service.Update` 在 region **真正变化**时递增 `policy_version`（改 name/status/domain 不递增），触发各 auth 实例对账重载。
- **兼容性（历史记录，已于 §4.24 全部删除）**：`GormConfigReader` 退化为薄封装并标记 deprecated，`ConfigReader`/`SetConfigReader` 类型保留给 captcha/public 只读路由；`SetClaimsProvider` 删除；`NewServer` 可变参数签名不变。

**已确认的权衡（不可省略）**：
1. **可用性下降**：DB 故障且缓存过期时由「降级默认配置放行」改为 503 拒绝——安全不变量优先于极端故障下的可用性。
2. **最终一致**：region 变更靠 version 对账 + 30s TTL 生效，对账失败退化为 TTL，**非实时**。auth-service 仍未接 MQ 订阅、未做 RBAC 内存化；生产鉴权链路仍是 gRPC `ValidateToken` → DB 直读，「用户停用立即生效」仍由 DB 直读保证，不得宣称内存化已落地。
3. captcha/public 只读路由仍读兼容层，其底层错误语义随之 fail-closed，对 public 端点的可用性影响需评审确认。
4. OIDC Refresh 路径在 refresh token 已被 Redis 轮换之后才做准入，跨区拒绝时旧 token 有轮换副作用但不签发任何新 token；Exchange 路径在保存 refresh token 前准入，无此副作用。

**测试**：module 单测 13 例（地域 6 组合、TTL 过期、version 对账、`Invalidate`、503、精确 APIError、空 tenantID 兼容、Stub、兼容层）；四入口新增跨区零副作用断言；写入侧 version 递增断言。删除测试验证：删 `checkRegion`/TTL/`Invalidate` 删 key 中任一处，对应测试失败；重演 `configFor` 吞错 bug，四入口测试失败——证明 seam 真实且不可降级。10 个 Go module build/vet/test（`go test -count=1`）全绿。

> **后续清理（2026-11-29，同日）**：按「开发阶段不做旧代码兼容」决策，`AdaptLegacy`/`LegacyConfigReader`/`legacyAdmission`、`SetConfigReader` deprecated 兼容层已删除，captcha/public 只读路由改走 `Admit(...).Config()`，随底层 fail-closed。`tenantadmission.Service` 核心（地域/TTL/version/503）零改动。

### 4.21 已完成：一次性凭据与主体凭据作废深模块（架构评审 round2 候选2+3，2026-11-29）

设计全文见 `docs/security-modules-design.md`。**两项均为安全不变量，本轮按「开发期不兼容」原则直接替换旧实现，不留兼容层。**

**C2 · 一次性凭据 `apps/auth-service/internal/onetime`**：
- 问题：一次性语义在七处各自实现且不一致——passwordreset/federation/captcha/webauthn 各自 `GETDEL`、federation Memory 版「先删后判」、MFA 恢复码 `WATCH` + 3 重试耗尽返回 `false,nil`（把并发冲突伪装成"码不存在"）；`oidc/flow.go` 注释称生产用 Redis，但 `main.go` 实际装配 MemoryCodeStore/MemoryRefreshStore，跨实例保证为零。`ARCHITECTURE.md` 承诺 Redis 存储未兑现。
- 实现：唯一 seam `Credential.Issue/Take`，`Take` 返回**四态** `Result{Outcome, Err}`：`Consumed`（原子成功）/ `NotFound`（不存在或已过期）/ `Conflict`（并发重试耗尽，Err 非 nil，**绝不可当 NotFound**）/ `Unavailable`（存储不可用，fail-closed）。内部 seam `Backend{Set, GetDel}` 三个 adapter：Redis（生产 GETDEL）/ Memory（测试）/ Conflict（可编程冲突，仅契约测试）。`New(b, maxAttempts)` 仅对 `ErrTransientConflict` 重试。
- 九处消费点全切：passwordreset、federation state（Memory+Redis）、captcha 两处、webauthn ceremony、MFA 恢复码、OIDC code、OIDC refresh。**共享契约测试 `RunCredentialContract` C-01~C-10**（并发 20 goroutine 恰一次成功、重复消费、过期、跨实例、冲突后成功、**冲突耗尽 ≠ NotFound**、存储错误、JSON roundtrip、key 隔离、空参数拒绝）在全部 adapter 上跑同一组。生产 `main.go` 注入 `onetime.New(RedisBackend, ...)`，删除内存 code/refresh 实现并有源码级装配断言守护。
- MFA 恢复码改为每码一 key（`iam:mfa:{tenant}:{user}:rc:{gen}:{Digest(code)}`，TTL 90 天），breaking storage change（开发期可接受）；重新绑定换 secret 即让旧码不可达。

**C3 · 主体凭据作废 `packages/go/platform/credentialrevocation`**：
- 问题：「旧凭据立即失效」是安全不变量，但 auth 与 admin 两套流程各自编排撤销顺序，错误被 `_ =` 与 warn-only 吞掉；读端 fail-closed 被写端 fail-open 抵消。测试桩恒返回 nil 只断言 called 长度，失败路径零覆盖。
- 实现：唯一 seam `SubjectRevocation.Revoke(ctx, Scope) error`，调用方只声明「主体已作废」并原样上抛错误。内部 `Sink` 区分**关键步骤**（`RevokeUser`，失败即 fail-fast 返回 503 `STATE_UNAVAILABLE` 且不继续）与**非关键步骤**（删会话 / session / jti，全试并内部 `Reporter` 聚合，不返回给调用方）。两个真实 Sink adapter：auth-service `RedisSink`（oidc.RevocationStore + sso.Store；nil-rdb/nil-store 由原来 `return nil` 改为 `ErrRevocationUnavailable`）、admin `GRPCSink`（`err!=nil`/`resp==nil`/`Revoked==false` 一律拒绝伪成功）。`MemorySink.SetFail(step, err)` 支持失败注入。
- **revoke-before-write**：passwordreset.Reset 与 admin 四个动作（suspended/deleted/password_changed/password_reset，含 SCIM）在 repo 写库**前**先 Revoke，失败返回 503 且状态/密码不改；旧的写库后 `_ =` 与 warn-only 分支全删。gRPC `RevokeUserTokens` 失败改返回 `codes.Unavailable`，删除 `revocations==nil → Revoked:true` 伪成功。
- **refresh 撤销（2026-11-29 QA 第1轮修复）**：OIDC Refresh 重放改调 C3 撤销用户，替换原家族遍历。QA 发现初版实现里 refresh store 自建了 `familyRevoked` 独立 key 作读侧守卫，与 C3 的 user marker 构成**双真相源**——C3 停用/改密只写 `userRevokedKey`，不写 family key，导致**被停用用户仍能靠未轮换的旧 refresh token 无限续期**（高危）；且 family key 的 Redis 读错误被当成"未撤销"静默放行（中危）。修复为**删除 familyRevoked 第二真相源，C3/oidc.RevocationStore 的 user marker 成为唯一真相源**：`Rotate` 强制查 `IsRevoked`（用 `refreshRecord.IssuedAt` 走 `iat <= marker` 判定，撤销后新签发的 token 仍可用），查询失败或依赖缺失一律 503 fail-closed；重放时仍调 C3 Revoke，其写下的 user marker 自然覆盖全部早于 marker 签发的 refresh token，无需第二状态。生产 `main.go` 中写侧 RedisSink 与读侧 RefreshStore 共用同一 `RedisRevocationStore` 实例。附带修复：`Flow.Refresh` 原用 `%w` 包装 `*APIError` 会被 `response.Fail` 精确断言降级成 500，现改为命中时原样返回，守护 503 语义。6 个回归用例含 QA 原始复现，删除测试验证两处守护敏感。
- 为让 `errors.Is(err, ErrUnavailable)` 成立且 `response.Fail` 保持精确 `*APIError` 断言，`response.APIError` 增加可选 `Cause` 字段与 `Unwrap()`（纯增量）。

**已确认的权衡**：revoke-before-write 的可用性代价（撤销失败 503 不落库；撤销成功但写库失败则用户被登出）已接受，不得回退 warn-only；非关键失败内部聚合而非上抛（运维经 Reporter 观察）；captcha/public 只读路由随底层 fail-closed（用户已接受）；503 与 C1 共用，需确认网关不无限重试。

**测试**：契约测试 C-01~C-10 覆盖全部 onetime adapter；C3 顺序/关键失败 503/非关键聚合/幂等四组单测；端到端注入断言（改密失败密码哈希未变、admin 失败状态未变、gRPC codes.Unavailable、GRPCSink 拒绝伪成功）。删除测试：合并 Conflict/NotFound → MFA 冲突用例失败；关键失败改 warn → 端到端注入用例失败；main 改回 Memory → 装配断言失败。10 个 Go module build/vet/test（`go test -count=1`）全绿；C1 `tenantadmission` 核心零差异。QA 独立验证两轮，第 1 轮发现并修复 refresh 双真相源漏洞（见本节 refresh 撤销条目），第 2 轮判定 NoOne。

**已知限制（非阻断）**：撤销时间点为 Unix 毫秒、token `IssuedAt` 为 Unix 秒，`revokedAfter` 用 `iat*1000 <= marker`。**撤销后同一秒内重新签发的 token 会被判为"撤销前签发"而误拒**（窗口 1 秒，方向 fail-closed，不产生安全绕过）；`revokedAfter` 自 C1 起未改动，属既有语义。若需支持"撤销后同秒重登立即可用"，需把 iat 提升到毫秒精度。另：`-race` 因本机无 C 编译器未实测（以并发压测 + mutex 审查替代）；真实 Redis GETDEL 集成未实测（无 redis-server，生产读写共用同一实例的结论来自装配与 key 名实证）。

### 4.22 已完成：前端提交事务与租户查询 seam（架构评审 round2 候选4+5+6，2026-11-29）

设计全文见 `docs/frontend-data-modules-design.md`。按「开发阶段不做旧代码兼容」原则直接替换旧实现，不留兼容壳。

**C4 · React auth transaction（`packages/sdk-react`）**：
- 问题：六个页面各自复制 busy/error/跳转状态机，`sdk-react` 承诺承载它的绑定只有一个常量；needs_mfa 挑战态接入会复制第七份。
- 实现：`auth-transaction.ts` 深模块，唯一 seam `AuthTransaction.submit(intent)`，返回三态 `success`/`mfa-required`/`failed`（`AuthResult` 带 `Destination` 与 `MfaChallenge`）；`AuthState{busy,error,challenge,credentials,screen}` 由 module 持有。不变量：validate 在 module 内且失败零 IO；login/sso 遇 needsMfa → 存 challenge + 跳转 mfa 屏、**绝不 assign 授权地址**；mfa 提交从 challenge 取 token 成功后才 authorize；busy 在 finally 清；`IAMError.code` 保留。React 绑定 `IamProvider{client,navigate,t,children}` + `useAuth():AuthTransaction`（兑现 ARCHITECTURE §305 定稿 API）。两个 adapter：`SdkAuthOperations`（唯一 import @iam/sdk-js）/ `MemoryAuthOperations`；`BrowserAuthEffects`/`MemoryAuthEffects`。六页退成薄 adapter（只 `submit({kind,...})` + 读 state）。
- **needs_mfa 端到端已打通（2026-11-29）**：后端 `mfachallenge` 深模块 + Login 签发 + verify 双路径 + SSO Session 建立，`sdk-ops` 用 `challenge-normalizer.ts` 读 `mfa_token`，TODO 已删；状态机六页零改动。见 §4.22。

**C5 · Admin write transaction（`apps/console-web`）**：
- 问题：`mutate` 擦除返回值与错误码——live 分支丢弃服务端返回值、local 分支不计 attempt、`IAMError.code` 降为字符串，`createScimToken` 一次性明文被吞而 UI 正提示「请立即保存」；失效只在 live 分支发生，演示模式绕过。
- 实现：`write-transaction.ts` 深模块，唯一 seam `execute<T>(spec:WriteSpec<T>):Promise<WriteResult<T>>`；module 独占模式仲裁（live/local-gap/demo）、失效、通知、返回值与机器码、单次凭据。`WriteSpec` 声明式 `live:null` 表示后端缺口、`refresh:"server"|"none"` 声明失效、`onCredential` 提取一次性明文；`WriteResult` 同时带 `value`/`code`/`credential`。31 个写 action 经 `write-actions.ts` spec 工厂全部改走 execute（逐行核对：10 个有 live、21 个缺口）；`store.tsx` 从约 390 行降到约 150 行装配。SCIM Token 明文用 `OneTimeCredentialModal`（复制 + 关闭即清），api.ts 返回类型收紧 `{token:string}`。缺口文案逐字沿用「后端尚未提供该接口，已更新本地视图」+ `*.LOCAL_GAP`，demo `*.DEMO_OK`，不伪造明文。
- 与 c6 后的 Envelope 语义对齐：机器码 `code` 贯通到 `Notice.code` 与 `WriteResult.code`，不再降为字符串。

**C6 · Tenant-scoped query（`packages/go/platform/db`）**：
- 问题：c1 之后 `Store.Scoped` 句柄隔离已成立，但 `Raw` 是无契约逃生口，业务仓储重新手写 `tenant_id` 过滤，在文档记录的 JOIN 歧义场景（HANDOFF §292 真实故障）复发。
- 实现：`query.go` 深模块，唯一 seam `Store.Query(ctx, spec)`；`QuerySpec` 字段私有、构造子唯一入口：`Tenant(ctx)`（单表、`ResolveTenant` fail-closed）/ `TenantOf(ctx, table)`（生成 `"<table>.tenant_id = ?"`，表名经正则校验防注入）/ `System(reason)`（系统级豁免，reason 必填且内部 `WithSystemCall`）。`Query` 注入 WHERE 后返回 `Session(&gorm.Session{})` 保持 clone=2 隔离。**删除 `Store.Raw`/`Store.Scoped` 导出**；8 处生产 Raw + 约 30 处 Scoped 调用点全部迁移（含 `tenantadmission/gorm_source.go:33,56`，仅换句柄方式，`Admit` 地域/TTL/503 逻辑一行未动，靠原有 fail-closed 用例证明等价）。新增组合器 `QueryTenant(ctx, port)` 绕开 Go 两值返回限制，只委托 Query、不成为第二句柄来源。测试播种用 `System("test-seed")`；GORM 自身 `gdb.Raw("SELECT…")` 不动。

**测试**：三包 core 单测（sdk-react 12、console-web 11、db 全绿）+ pages-web AST 守卫（页面不得自持提交状态机）+ 19 项删除测试逐条变异验证（删 needs_mfa/authorize/validate/finally/错误码/live 返回值/机器码/凭据提取/缺口文案/失效声明/Raw 重导出/表限定/正则/reason/隔离/C1 回退痕迹等，全部按预期失败并逐字节恢复）。10 个 Go 模块 + 三个前端包 test/typecheck/build 全绿。前端单测用 Node 内置 runner（`node --test` + Node ≥22 原生 TS 类型剥离），零新测试依赖。

**已知限制**：needs_mfa 端到端待后端协议定稿（见下「needs_mfa 待确认清单」）；前端 CI 需 Node ≥22.6（更低需 `--experimental-strip-types`）；C1 `tenantadmission` 核心零差异。

**跨租户真库验证（2026-11-29 补充）**：`packages/go/platform/db/query_integration_test.go` 用 `TEST_PG_DSN` 在真实 Postgres 上验证三项——跨租户查询隔离（两租户各只见自己 1 个用户）、JOIN 表限定消除歧义（复现并治住 §292 故障场景）、无上下文 fail-closed；测试自播种/自清理独立租户 `t_query_it_a`/`t_query_it_b`。带 DSN 的 10 个 Go 模块全量测试通过（另需 `t_test` 租户下一个种子用户供 webauthn 集成测试使用）。QA 此前"跨租户未真库实跑"的遗留项已消除。

#### needs_mfa 端到端已打通（2026-11-29，按业界通行做法实现）

原「待确认清单」已由用户拍板并落地，设计全文见 `docs/needs-mfa-design.md`。最终协议（**注意字段名从早期假设的 `challenge_token` 收敛为 `mfa_token`**）：

1. **挑战签发**：`AuthUsecase.Login`/`ssoLogin` 密码校验成功后命中 `user.MFAEnabled || cfg.Auth.RequireMFA` → 返回 `*APIError{Code:NEEDS_MFA, Details:{mfa_token, expires_in:300}}`（HTTP **401**，认证未完成），**不签任何 token、不建会话、不保存 refresh**。
2. **字段与 TTL**：`mfa_token`；有效期 300s 由服务端 `mfachallenge.ExpiresInSeconds` 单一持有；`expires_in` 为相对秒数，前端 adapter 忽略（服务端权威 TTL），不做倒计时。
3. **verify 双路径**：`POST /api/v1/auth/mfa/verify` 接受 `{code, mfa_token?}`。有 token → `mfachallenge.Consume`（原子 GETDEL 防重放）→ 校验 `Challenge.TenantID == headerTenant` → `mfa.Verify` → 建 SSO Session + 下发 `iam_sso` Cookie（属性单一来源现已上移到 `internal/sessionissue`，见 §4.23），返回 `{verified:true,user_id,expires_at}`；无 token → 既有 Session step-up，行为不变。存储不可用/冲突在调 `mfa.Verify` 前原样透传 503，不吞成 500。
4. **一次性与跳转**：mfa_token 由 C2 `onetime.Credential.Take` 原子消费，重放被拒；成功后前端 `authorizeURL()` 走授权码流程，SSO Session 已由 verify 建立。

**实现要点**：新增 `apps/auth-service/internal/mfachallenge` 深模块（内部复用 `onetime.Credential`，不重造 GETDEL；两个 adapter Redis/Memory + `RunChallengeContract` C-01~C-08）；`response` 新增 `CodeNeedsMFA`→401、`CodeInvalidMFAChallenge`→401、`CodeMFANotEnrolled`→400；sdk-js `IAMError.details` 泛型透传 + `verifyMfa(code, mfaToken?)`；sdk-react 新增 `challenge-normalizer.ts`（读 `details.mfa_token`，删旧别名与 TODO），**状态机 `auth-transaction.ts` 与六页零改动**。

**已确认权衡/已知限制**：
- **首登死锁**：`RequireMFA=true` 且用户未绑定因子时签发挑战，verify 返回可诊断的 `MFA_NOT_ENROLLED`（400，文案「账户需要 MFA 但未绑定因子，请联系管理员完成因子绑定」）；但 enrollment 仍需有效 SSO Session，本轮未扩 enrollment 策略——此场景用户需管理员先协助绑定因子。
- **跨租户 token 先消费**（已在 §4.23 修复）：原实现「先 Consume 再校验 tenant」，跨租户请求可消耗他人挑战（DoS 面）；会话签发深模块把准入提到 Consume 之前，跨区请求不再触达挑战。
- **step-up 边角**：无 Cookie + 非法 JSON 现在返回 400（decode 优先），原为 401；合法 body 的成功/失败语义不变。
- Redis 集成未实跑（本机无 redis-server/`TEST_REDIS_ADDR`），生产 adapter 的跨实例与 TTL 契约由代码路径 + 源码装配断言守护，CI 配 DSN 后补跑。

---

### 4.23 已完成：会话签发深模块（架构评审 round3 候选1，2026-11-29）

设计全文见 `docs/session-issuance-design.md`。「开发阶段不留兼容层」，直接删除旧实现。

**问题**：「密码通过 + 因子通过 = 已登录」被劈成两半——`usecase.Login` 只签挑战后中止，后半段（准入 → SSO 开关 → TTL → 建会话 → 写 Cookie）独占在 `handler/mfa.go::verifyMfaWithChallenge` 的 60 行内联序列里，另有 4 个登录入口各重写一份。后果：Cookie 字面量 6 处、`ssoConfig` 逐字复制 2 份、错误码四种形态（`Internal`/`StateUnavailable`/裸 error 折 401/403）、`writeSSOSession` 自称「唯一来源」却只被 2/5 调用点使用。

**实现**：新增 `apps/auth-service/internal/sessionissue` 深模块，唯一 seam 两段式且顺序由类型强制：

```go
ticket, err := issuer.Admit(ctx, tenantID)                 // 准入 + SSO 开关 + TTL
issued, err := issuer.Issue(ctx, ticket, userID, secure)   // 建会话 + 完整 Cookie
issued.Write(w)                                            // 交付（属性不可被调用方改写）
sessionissue.Clear(w, secure)                              // 登出，与签发同一属性定义
```

- `Ticket` 字段全部私有、只能由 `Admit` 产出 → 「先准入再签发」在编译期成立，空 Ticket 无法拼装。
- 错误一律精确 `*response.APIError`：缺租户 400、跨区/关闭 SSO 403、存储不可用 503；调用方只 `response.Fail`，不得降级。
- `New(admission, sessions)` 两依赖构造必需，缺任一即启动失败（`main.go` 直接 `os.Exit(1)`），彻底删除「未注入则用默认配置放行」。
- **五入口统一**：`ssoLogin`、`verifyMfaWithChallenge`、`webAuthnLoginFinish`、`federation.Service.Callback`、`federation.Service.PasswordLogin` 全部改为 Admit→Issue；`federation` 的 `sessions`/`admission` 字段与 `createSession` 一并删除，返回类型改 `sessionissue.Issued`。
- **顺序统一为「先准入」**：`verifyMfaWithChallenge` 的 Admit 提前到 `Consume` 之前、federation 的 Admit 提前到 `states.Take` 之前——跨区/停用 SSO 的租户不再消耗挑战或 state。**注意这不等于消除 §4.22 的跨租户 DoS**：只要攻击者所在租户已准入，消费仍会发生在租户比对之前；彻底消除需先校验再消费（引入 TOCTOU），仍列为已知权衡。`federationError` 增加 `errors.As` 透传，403/503 不再被折成 401（顺带把 state store 的 503 从 401 修正）。
- **删除**：`handler/session_cookie.go`（`writeSSOSession`）、`webauthn_router.go::ssoConfig`（第二份逐字复制）、`WebAuthnRouter.SetAdmission`/`configs`、`federation.Service.SetAdmission`、`Router.SetMFAChallengeLogin` 的 `sessions`/`admission` 参数。`ssoCookieName` 常量由 `sessionissue.CookieName` 取代（读取方：主体解析、静默认证、登出）。
- **登出补齐属性**：原清除 Cookie 缺 `Secure`/`SameSite`，现与签发共用同一构造子。

**测试**：`sessionissue` 12 个用例（缺租户 400 / 准入 403 与 503 均原样透传 / 关闭 SSO 403 且零建会话 / 零 Ticket 拒签 / TTL 取已准入策略 / ttl<=0 回退默认 / 租户去空白 / 六项 Cookie 属性 / 存储故障 503 / 清除 Cookie 属性 / Cookie 副本不可被改写）；`federation/admission_gate_test.go` 3 例（准入拒绝时 **state 未被消费**、关闭 SSO 的 LDAP 登录在触达适配器前 403、Cookie TTL 取已准入策略）；`handler/session_issuance_guard_test.go` 改为扫描 **internal/ 全树**并容忍换行/空格写法（`http.Cookie{` / `http.SetCookie` / `"iam_sso"` 字面量 / 四参 `Create`），删除 `writeSSOSession` 后 federation 那半边也在覆盖内；`main_wiring_test.go` 改为断言 **实参是 `admission`**（正则容忍换行）并禁用 `NewStubAdmission`，不再是片段计数。变异验证 4 项（去掉 `ticket.admitted` 守卫 / 改 `MaxAge` 为 0 / 在 federation 里拼 Cookie / 把 `admission` 换成 `NewStubAdmission`）均按预期失败并逐字节恢复。auth-service 17 个包 `go build`/`go vet`/`go test -count=1` 全绿。

**已知限制 / 权衡**：
- 签发器的 `secure` 由调用方按 `req.TLS != nil` 传入——这是模块唯一无法自行得知的传输事实，显式参数而非让调用方拼 Cookie。`Issued.cookie` 私有，只暴露 `Write(w)` 与属性副本 `Cookie()`，调用方改不了响应里的属性。
- **Passkey 成功路径的 Cookie 断言仍无单测**：`login/finish` 需要真实 WebAuthn 断言（虚拟认证器只在 `webauthn/e2e_test.go` 且需 PG+Redis），路由层目前只覆盖 400 分支。`issued.Write(c.Writer)` 那一行若被删，现有测试不会失败——按候选 2 之后的测试补强项处理。
- `OIDCRouter.ssoConfig`（仅 `authorize` 的静默认证与 TTL 续期使用）与其 `configs` 兼容层仍在——**已于 §4.24（round3 候选 2）随准入 seam 去可选化一并删除**。

---

### 4.24 已完成：租户准入 seam 去可选化（架构评审 round3 候选2，2026-11-30）

设计全文见 `docs/tenant-admission-seam-design.md`。「开发阶段不留兼容层」，直接删除而不是标记 deprecated。

**问题**：§4.20 把地域判定收进 `tenantadmission` 并把 fail-closed 写成契约，但 seam 本身是**可选**的——6 处 `admission != nil` 分支、5 种「没准入怎么办」，外加一个 deprecated 的 `usecase.ConfigReader`/`GormConfigReader` 兼容层（内部又 `NewService` 一次，于是全进程有第二个 cache / 第二个 30s TTL / 第二个 `Invalidate`，生产 `Invalidate` 零调用），`policy_version` 也有两处读取（`grpcserver.GormStateReader.PolicyVersion` + `tenantadmission`），其中前者带一个 `0 → 1` 补丁。契约写在注释里，结构上却处处可以绕过。

**实现（replace，不是 layer）**：

- **构造必需 + `MustAdmission`**：`tenantadmission.MustAdmission(a)` 在 `a == nil` 时 panic（沿用 `federation: session issuer is required` 风格）。`NewAuthUsecase` / `oidc.NewFlow` / `passwordreset.NewService` / `grpcserver.NewServer` / `NewCaptchaRouter` / `NewPublicRouter` / `NewOIDCRouter` 全部在构造参数上要求 admission 并经过它，于是**没有实例是「准入未注入」的**，6 处 `if admission != nil` 无处可写。
- **删除**：`usecase.ConfigReader`、`usecase/gorm_config_reader.go`（整文件）、`SetAdmission`（5 处）、`SetCaptchaAfter` + `captchaAfter` 字段、`handler` 三个路由的 `configs` 字段、`SetSSO` 的 `configs` 参数、`StateReader.PolicyVersion` 与 `GormStateReader.PolicyVersion`。
- **`policy_version` 单一来源**：只有 `Admission.PolicyVersion()`；`0 → 1` 归一化只发生在 `Service.Admit` 出口一处（`DefaultPolicyVersion`），缓存内保留数据源原始值以便 version 对账仍在同一表示域比较。
- **两个只读端点转 fail-closed**：`GET /api/v1/captcha`（旧：准入失败退 `ModeImage` 照常发挑战）与 `GET /api/v1/public/tenants/:t/config`（旧：`if err == nil` 吞错后返回**默认策略**）现在一律 503。权衡：旧「可用性」是假的（渲染出与租户真实策略不符的表单，提交后照样被拒），且同一时刻登录本身也已 503。
- **`CAPTCHA_AFTER` 环境变量删除**：它只影响已被删除的 nil 分支（生产装配恒注入 admission，该 env 早已无效果）。真实来源是租户配置 `LoginPolicy.CaptchaAfter`，未新增替代 env。
- `main.go` 装配重排：admission 先构造（全进程唯一一次 `NewService`），再注入 usecase / flow / grpc / 两个只读路由 / oidc 路由。

**顺带修掉的 2 处新 fail-open**：

1. `grpcserver.ValidateToken`：`if version, err := s.states.PolicyVersion(...); err == nil { policyVersion = version } else { slog.Warn(... using token claim) }` —— 策略版本查不到时**静默沿用 token 里的旧 pv 并返回 `valid=true`**。现在 pv 取自已准入上下文，准入失败即 `STATE_UNAVAILABLE`/`TENANT_REGION_MISMATCH`，没有回退。
2. `tenantadmission.NewService(nil, ...)`：旧实现退到 `MemoryTenantSource`，进而在 `Load` 得到 `ErrNotFound` 后**返回默认配置放行**。现在 nil source 直接 panic（装配错误启动期暴露）。

**测试**：约 20 处构造签名迁移（`usecase`/`oidc`/`passwordreset`/`grpcserver`/`handler` 及 `main_wiring_test.go`）；新增守护用例——`TestLoginFailsClosedOnAdmissionUnavailable`（503 且 lockout 与 UserReader 调用计数均为 0）、`TestCaptchaGenerateFailsClosedOnAdmissionUnavailable`（503 且无 challenge）、`TestPublicConfigFailsClosedOnAdmissionUnavailable`（503 且不含策略字段）、`TestValidateTokenNormalizesZeroPolicyVersion`（DB pv=0 的租户返回 1；若「沿用 token 旧值」回退存在则返回 5）、`TestNewServiceRejectsNilSource`、`TestMustAdmissionRejectsNil`、`TestAdmitNormalizesZeroPolicyVersion`、`TestMainWiresSingleAdmissionInstance`（`main.go` 只能 `NewService` 一次且六个消费者都用同一个变量）。`fakeStates.PolicyVersion` 已不存在，gRPC 拒绝用例额外断言权威状态查询次数为 0。auth-service 17 个包 `go build`/`go vet`/`go test -count=1` 全绿；变异验证 2 项（塞回 `configFor` 的 nil 分支、塞回 gRPC 的 pv 回退）均按预期变红后撤销。

**已知限制 / 权衡（本轮明确不做）**：

- `Admit(ctx, "")`（无租户上下文）仍返回默认配置且不校验地域。这是 module 内部残留的 fail-open 形状，但语义是「无租户」而非「准入可选」；收紧会把 `passwordreset.Reset` 的错误码从 503 变 400，需产品确认，建议单列候选。
- ~~OIDC 签发 token 里的 `pv` 仍恒为 0（`flow.go` 的 `refresh.Save`/`signTokens` 实参），与 gRPC 返回的真实 pv 不一致；改动会变更已签发 token 的可观测字段，单列候选。~~ **已于 `4b83e56` 修复**：授权码与 refresh 轮换均写入 `adm.PolicyVersion()`，id_token 也改为独立 `idTTL`。
- `sessions`（SSO）仍是可选 setter（`SetSSO`），与准入是两条 seam，本轮不混入。
- `pages-web` 未对 `public/config` 的 503 增加显式「服务暂不可用」态（`App.tsx` 用 `allSettled` 且 `config` 可为 null，页面仍渲染）——记 backlog。
- `sessionissue.New` 内部仍自带 `admission == nil` 检查（该 module 上一轮已把依赖做成构造必需并 `os.Exit(1)`），语义一致，未改动。

---

### 4.25 已完成：架构评审 round3 候选 3–20 全量并行收口 + 独立 QA 复核（2026-11-29 / 11-30）

设计入口：`docs/console-web-design.html`（其余发现的原始清单）。按**文件所有权**而非候选编号切成 7 条并行轨道，3 波共 10 个 agent；随后 4 路独立 QA 复核，发现的缺陷已全部修复并单独提交。全部 15 个提交：

| 提交 | 主题 |
|---|---|
| `4b83e56` | OIDC 签发一致性、gRPC 准入门面、注册枚举 oracle |
| `8ac76ea` | handler 三处 fail-open、MFA secret 清理 |
| `8fd5bfd` | `response.Fail` 改 `errors.As`（传输层根因） |
| `77b9f75` | IdP 凭据落库即密文、读路径掩码 |
| `62fbc11` | 授权编排合一、用户事件落地、乐观锁原子写 |
| `7be5c48` | 前端去假门禁、错误与 i18n key 收口 |
| `26528b3` | 控制台写意图 spec + 双 adapter、数据来源显式化 |
| `27e635e` | 租户身份只从 ctx 解析 |
| `9e01044` | `onetime` 四态映射收口、契约测试改测 adapter |
| `b3c409e` | admin service 边界、分页与 ID 收敛 |
| `d713a8c` | QA 修复：503 不泄漏底层错误、MFA 解绑顺序、gRPC 错误语义 |
| `37f0cb8` | QA 修复：IdP 更新深合并，避免静默清空凭据 |
| `bd00912` | QA 修复：概览来源徽标、注册/找回空表单校验 |
| `1385bce` | MySQL 真库验证 IdP 加密配置的 JSON 列回环 |

**关键设计决策（不是单纯的重构）**：

- **错误语义分层**：`response.Fail` 原本用 `err.(*APIError)` 精确类型断言，任何 `%w` 包装都会把精确 503 折成 500。改为 `errors.As` + typed-nil 守卫，`APIError` 增可选 `Cause` 与 `Unwrap()`（platform 层仍零依赖）。这是一切 fail-closed 在传输层不被吞掉的根因修复。配套约定：**503 的 `details` 不得携带底层错误的 `Error()` 文本**——统一写固定分类值（`backend_unavailable` / `conflict_exhausted`），否则 DSN/口令会随错误响应外泄。
- **IdP 凭据单一真相源在仓储**：`Config` 是 `string` 却映射 `jsonb`/`JSON` 列，GORM 不做序列化；配了 `IDP_ENCRYPTION_KEY` 后直接写 `enc:v1:...` 会被 PostgreSQL 以 22P02 拒绝。加密 + JSON 序列化收进 `GormIdentityProviderRepository`：写入为 JSON 字符串字面量（密文整体是合法 JSON），读出统一解密。handler 只返回掩码视图；更新时对库中已解密配置做**通用递归深合并**（敏感键缺失/掩码/空串均保留库值），避免精简请求静默清空凭据。MySQL 8 真库验证：`JSON_TYPE(config) = STRING`，加密回环通过（`1385bce`）。
- **租户身份不可从参数注入**：仓储接口删掉 `tenantID` 参数，WHERE 永远来自 ctx；实体自带的 `TenantID` 只做一致性校验（`ErrTenantMismatch`），不一致即拒绝。租户解析收敛为 `db.ResolveTenant(ctx)` 一处，`X-Tenant-ID` 头兜底只作为无认证 ctx 时的入口，解析失败 fail-closed。
- **乐观锁统一为原子写**：users/tenants/orgs 由整体 `Save`（零值覆盖 + upsert）改为字段级 `Updates(map)` + WHERE；SCIM 的 group/userExt 改为同一 UPDATE 内 `WHERE version = ?` CAS + `gorm.Expr("version + 1")`，冲突 404/409 分离。
- **授权编排只有一份**：`authorize(kind, decide)` 合并 `RequireOrgPermission`/`RequireABACPermission` 两份 45 行拷贝；生产只挂 `WithABAC` 一个入口，`CheckWithAttributes` 内部复用 `CheckInOrg`，不存在双重 checker。用户变更事件经 `UserEventPublisher` 落地，写入后失败走 Reporter 聚合（不回滚、不上抛——写库已提交，此时报错等于谎报变更未生效）。
- **一次性凭据四态映射只有一份**：`onetime.Result.Resolve(Policy)` 是唯一消费入口，`Conflict`/`Unavailable` 结构上无法被配置成 `NotFound`；8 个 adapter 退化为极小策略对象。`contracttest` 移出生产包（`testing` 不进二进制），契约测试改测各 adapter 的四态领域映射。
- **前端「双真相」收敛**：console 的 31 个写 action 从「每处写 live + applyLocal 两份」改为「一份 spec + 两个 adapter」；`DataOrigin(live|demo)` 让概览每张卡按真实集合来源显示徽标，本地 adapter 不再伪造随机 ID / `lastLogin` / `mfa`。sdk-react 删除 register/forgotPassword 的假 captcha 门禁与零调用 `verifyCaptcha`，补齐这两个意图的零 IO 校验。

**有意的行为变更（影响客户端）**：非法分页参数由静默默认改为 400；改绑手机号/邮箱要求撤销服务可用（否则 503，与改密/停用一致）；IdP key 重复 500→409；注册/找回页去掉验证码（后端本就不校验）；OIDC token 现在携带真实 `policy_version`；SCIM 用户名重复 detail 文案统一；gRPC `GetSession`/`CheckUsers` 准入失败改为 fail-closed 响应体（`err=nil`，全 false）而非 gRPC status error。

**独立 QA 复核**：4 路并行（admin 双提交 / auth 三提交 / OIDC+IdP+乐观锁 / 前端双提交），共 20+ 次变异验证。判定分别为 `QA` / `Engineer` / `Engineer` / `QA`，发现并已修复：503 details 泄漏底层 DSN（Major）、MFA 解绑先删 secret 后写 flag 导致用户被锁在 MFA 外（Major，改为先清 flag 再删 secret）、IdP 更新静默清空凭据（Major）、概览卡片 demo 冒充真实（Major）、gRPC 错误语义不一致、注册/找回空表单可提交。

**验证**：Go 3 应用 + 6 包 build/vet/test 全绿；前端 4 包 typecheck/test/build 全绿（sdk-react 30、sdk-js 4、pages-web 4、console-web 16）；`go list -deps ./cmd/auth-service | grep -c testing` = 0；PostgreSQL 与 MySQL 真库用例均实跑非 skip。

**已知限制 / backlog**：

- ~~`users` 表没有 `version` 列，同列并发后写覆盖仍存在。~~ **已解决**：`000010_user_version`（PG/MySQL）加 `users.version BIGINT NOT NULL DEFAULT 1`；`GormUserRepository.Update` 与内存版统一 `WHERE version = ?` CAS + `version + 1`，陈旧版本返回 409 `ErrVersionConflict`（行不存在仍 404），成功后实体版本递增；auth-service 的 `UpdatePasswordHash` 同步递增，避免找回密码这条跨服务写入绕过版本检测。真库 PG/MySQL 与内存版并发用例（8 写仅 1 成功）均实跑通过。
- ~~SCIM 双版本未合并。~~ **已解决**：`000011_drop_scim_user_ext_version`（PG/MySQL）删除 `scim_user_ext.version`；SCIM Users 的 ETag / `If-Match` / `If-None-Match` / `meta.version` 全部改读 `users.version`，管理端改用户现在会推进 SCIM 版本。`scim_user_ext` 退化为纯属性存储（external_id 等），`Save` 改为 upsert 并支持软删恢复；PATCH 尾部用 `UserService.Touch` 统一 bump，覆盖只改扩展属性的场景。真库 e2e 的硬编码 ETag 改为读实际值（一次 PATCH 内多个写操作会多次推进版本）。SCIM **Group** 的 `scim_groups.version` 保持独立（无合并目标）。
- ~~lockout key 语义待定、admin 解锁是假解锁。~~ **已于 §4.26 修复**：手机号/邮箱/用户名归并到 userID key；新增 gRPC `ClearLockout`，admin 解锁会真正清掉 Redis 计数。`users.failed_count` / `locked_until` 仍是死列，仅作展示字段保留。
- MFA / passkey / federation / LDAP 登录**仍无账号级失败计数**。范围判断见 §4.26：不打算给 passkey/federation/OIDC/SAML 加账号锁定；MFA 的 per-session 上限已于 §4.27 实现。
- `/oauth2/authorize` 账密分支全链路会 `Admit` 3 次（handler `ssoConfig` + `Login.configFor` + `Flow.Authorize`），缓存命中仍每次查 `LoadVersion`。fail-closed 不受影响，但属性能放大，待评估是否在保留纵深防御的前提下合并。
- gRPC `GetSessionResponse` / `CheckUsersResponse` 的 proto 没有 `error_code` 字段，准入原因只写服务端日志，调用方无法区分「被拒绝」与「无此用户」；改 proto 需兼容性评审。
- QA 指出的测试盲区：11 个租户写入守卫仅 3 个被反向验证；SCIM `startIndex` 换算无用例；console 31 个 action 仅 3 个有路由断言。均为测试面，不阻塞放行。
- `pages-web` 未对 `public/config` 的 503 增加显式「服务暂不可用」态（沿用 §4.24 backlog）。

---

### 4.26 已完成：失败计数归并 + 管理员解锁修复（2026-11-29）

**归并语义**：lockout key 拆成两类（`internal/lockout/keys.go`）——`IdentifierKey(tid, 小写标识)` 与 `UserKey(tid, userID)`，用 `:id:` / `:u:` 前缀避免碰撞。`AuthUsecase.Login` 在准入后先解析用户：解析得到就只用 userID key（手机号/邮箱/用户名三种标识归到同一把锁，换标识无法绕过），解析不到才按 identifier 计（防对不存在标识的洪水尝试）。用户解析结果复用，不重复查库。

**管理员解锁（原为假解锁）**：`users.failed_count` / `locked_until` 是死列，真实计数在 auth-service 的 Redis；旧 `UserService.Unlock` 只清 DB 列，管理员点了解锁用户仍被锁。新增 gRPC `ClearLockout`（proto + buf 生成），auth-service 一次清掉 userID key 与用户手机号/邮箱/用户名三个 identifier key；admin 经 `internal/lockout.GRPCClearer` 调用，`ResilientClient` 补上代理方法（幂等，沿用重试/熔断口径）。清失败返回 503、错误原文只写日志不进 `details`，不谎报成功。

**范围判断（哪些登录方式需要失败计数）**：
- **账密**：账号级计数 + 锁定，已有并本轮修正。
- **MFA/TOTP**：不是独立登录方式，是密码通过后的第二因子（`Login` 先比密码，再返回 `NEEDS_MFA` 挑战）；另有 step-up 场景。TOTP 只有 6 位、验证窗口 ±1 步，需要限制，但**不应做账号级锁定**——否则攻击者可用错误 TOTP 锁定受害者。正确做法是 per-session 尝试上限（如 5 次作废当前挑战并要求重新输密码），列 backlog。
- **Passkey/WebAuthn**：服务端只存公钥、签名无法暴力猜解，**不需要失败计数**；已有 challenge 一次性与 signCount 防重放即可。
- **OIDC / SAML / 联邦登录**：认证委托给 IdP，本系统不持有口令，暴力破解是 IdP 的职责；**不做账号级失败计数**，靠 state/nonce/PKCE 防重放与端点级速率限制。
- **LDAP**：若由本系统直接 bind 口令，则由 LDAP 侧策略负责锁定；本系统不做第二层账号锁定，避免双策略互相放大。

**测试**：归并用例（手机号错到阈值后邮箱/用户名即使密码正确也被锁）、不存在标识仍计数；gRPC 解锁清 4 个 key、缺依赖/后端故障/跨区三种 fail-closed；admin 解锁调用 clearer、清失败 503 且不泄漏底层错误。三次反向验证（不归并、不清 Redis、漏清 identifier key）全部按预期变红后撤销。auth 17 包 / admin 8 包 build+vet+test 全绿，真库 PG 回归通过。

---

### 4.27 已完成：MFA 挑战 per-session 5 次上限（2026-11-29）

**起点**：`mfachallenge.Consume` 用 GETDEL 原子消费，TOTP 输错一次挑战就没了——上限实际为 1，安全但 UX 很差（输错一位要重输密码）。

**实现**：
- `Challenge` 增加服务端签发的 `Attempts`；`MaxAttempts=5`。`Store` 新增 `Reissue(ctx, c)`，仅接受 `0 < Attempts < MaxAttempts`，达到上限返回 401 不再续期。
- `verifyMfa` 处理流程：挑战租户校验 → `mfa.Verify`；仅 `ErrInvalidCode` 触发续试（未绑定因子/后端故障重签无意义）。前 4 次输错返回 400 + `details.{mfa_token: 新token, attempts_left}`；第 5 次返回 401 `INVALID_MFA_CHALLENGE`，必须重新输密码。旧 token 已被 GETDEL 消费，新 token 可正常完成挑战。
- 顺带去掉 `mfachallenge.Issue` 的 503 `details.reason` 中底层错误原文（沿用 §4.25 的泄漏约定）。
- SDK：`verifyMfa` 返回 `MfaVerifyResult`（`ok` / `retryToken`），把后端重签的 token 交还状态机；`AuthOperations` 接口与内存 adapter 同步。状态机在可续试失败时替换 `state.challenge.token`，次数用尽则清空挑战要求重新登录，任何失败都不跳授权页。

**测试**：handler 层 4 次续试 token 各不相同、第 5 次 401 且无 token、旧 token 失效、新 token + 正确 TOTP 成功；SDK 层成功/续试/用尽/系统错误四种返回；状态机层换 token 不授权、用尽清空、成功授权。三次反向验证（handler 不重签、状态机不换 token、SDK 丢 token）全部按预期变红后撤销。auth 17 包、admin 8 包、前端 37/4/4/16 用例全绿。

---

### 4.28 已完成：架构评审遗留候选全量清口（2026-11-29）

round2/round3 的 1–20 号候选落地后，HANDOFF 里仍散落着若干「单列候选 / backlog」。本轮把其中**不依赖外部资源与产品拍板的 5 项**全部做完，每项均带反向验证：

1. **`Admit(ctx, "")` fail-open 收紧**（`278e1f9`）：原 `loadFresh` 对空租户返回默认配置且不设地域限制。现在 `Admit` 入口与 `loadFresh` 双重守卫，空/纯空白租户返回 400 `VALIDATION_ERROR`（`TenantRequiredDenial`），不查库。**行为变更**：此前依赖空租户放行的调用方（如 `passwordreset.Reset` 在 ctx 无租户时）现在得到 400，而非静默使用默认配置。
2. **authorize 三次准入合并**（`d4d4a50`）：账密分支的 `ssoConfig` / `Login.configFor` / `Flow.Authorize` 三处 `Admit` 是纵深防御（防绕过 handler 直接签发），不能删调用，但缓存命中时各查一次 `LoadVersion`。新增请求级 memo 装饰器（`tenantadmission.WithRequestMemo` + `NewRequestMemoized`）：同请求同租户的后续 `Admit` 复用首次结果，底层只查一次。**三条不变量**：memo 生命周期=单请求（不跨请求、不陈旧）；失败结果绝不写入；不同租户隔离。绕过 handler 的调用方因 ctx 无 memo 仍走完整判定。端到端断言底层调用从 3 降到 1。
3. **gRPC `GetSession`/`CheckUsers` 补 `error_code`**（`f8874d0`）：proto 两个 Response 各加 `string error_code`（新字段、向后兼容）。准入拒绝=`TENANT_REGION_MISMATCH`/`STATE_UNAVAILABLE`，缺租户/会话=`TENANT_MISSING`/`SESSION_NOT_FOUND`，存储故障=`STATE_UNAVAILABLE`，**空串=查询正常完成**（含无此会话/用户停用）。此前两者都返回 `Active=false`，调用方无法区分重试与正常结果。
4. **测试盲区补齐**（`6be7209`）：仓储层全部 14 处 `tenantForDeclared` 写守卫纳入反向验证（此前仅 3 处）；SCIM 1 基 `startIndex` 换算与非法值 400；console 全部 31 个写 action 的 intent 与 localOnly 路由表驱动覆盖（此前仅 3 个）。
5. **pages-web 503 显式态 + Passkey Cookie 守卫**（`69f8010`）：`App.tsx` 不再用 `allSettled` 静默吞掉 `public/config` 失败，改为渲染 `ServiceUnavailable`（zh-CN/en-US 文案 + 重试），失败态替代而非叠加登录页；源码级守卫确保五条登录入口的 `sessionIss.Issue` 后必下发 Cookie（此前删掉 Passkey 的 `issued.Write` 无测试会红）。

**验证**：每项的反向验证均按预期变红后逐字节撤销（空租户放行 / 不建 memo / 抹掉 error_code / 吞掉守卫 / intent 拼错 / 删 503 态 / 删 Cookie 写入）。auth 17 包、admin 7 包 build/vet/test（含 PG 真库）全绿；pages-web 6、console-web 17 用例与 typecheck 全绿。

**真实凭据联调（环境依赖，非代码缺口）**：阿里云短信/邮件、微信/支付宝、SMTP 只做了协议层 httptest，真实账号密钥未提供。用户已确认接受协议层测试，此项结案。

---

### 4.29 已完成：RBAC 策略内存化接入 gRPC ValidateToken（2026-11-29）

> **注**：本节的 `rolesnapshot` 已在 §4.30 集中式鉴权改造中被 `policysnapshot` + `Authorize` 取代。保留本节作为决策演进记录。

经核实，admin 侧内存化早已落地（`main.go:114` 构造 `rbac.NewWithTTL`，`router.go:66` 全局挂 `RequireABACPermission`，MQ 经 `SnapshotFreshness` 调 `Invalidate`）。真正缺的是 auth-service 的 gRPC `ValidateToken` 仍走 DB 直读——本轮补齐。

**实现**：

- 新增 `internal/rolesnapshot` deep module：按租户缓存「用户→角色 code」快照，`RolesFor` 单 seam。TTL 兜底（默认 30s，env `POLICY_CACHE_TTL_SECONDS`）+ `Invalidate(tenantID)` 供 MQ 主动失效；同租户并发加载合并为一次（singleflight）；加载失败返回精确 503 `*APIError`，**不降级用 token 里的旧角色**；用户无角色是合法空结果，与加载失败严格区分。
- `GormSource` 一次查全租户 `role_bindings` + `roles`（code 而非 ID、软删角色跳过、租户隔离），替代逐用户 N 次查询。
- `grpcserver.Server` 新增 `SetRoleSnapshot`（setter 模式，`NewServer` 签名不变、测试基建零改动）。ValidateToken 的角色判定优先走快照，未注入时退回 `StateReader` DB 直读。**用户启用状态（UserActive）始终走 DB 直读**——"停用立即生效"是已验证保证，不随内存化退化（ARCHITECTURE §6.3 允许此短路）。
- main.go 装配：`mq.Open(env("MQ_DRIVER","memory"))` → 订阅 `policy` topic（`AUTH_INSTANCE_ID` 消费组）→ `EventPolicyChanged` 时 `Invalidate(ev.TenantID)`。TTL 是失效消息丢失时的兜底。

**设计偏差（已写入 ARCHITECTURE §6.3）**：`policy_version` 实际只在地域/租户配置变更时递增，角色绑定/权限/组织树变更不递增（且无角色写端点），因此设计的「版本对账」对 RBAC 策略变更无效——角色快照的兜底是自身 TTL + MQ 失效，而非 version 对账；租户配置的 version 对账仍由 `tenantadmission` 负责。MQ payload 的 `Version` 目前硬编码 1、消费者只读 Type/TenantID，失效走全量重载而非增量 addPolicy。

**验证**：module 7 条（复用/失效重载/租户隔离/失败 503 不泄漏底层/空角色合法/8 路并发仅 1 次加载/TTL 过期）；ValidateToken 集成 3 条（角色来自快照且 DB RolesForUser 零调用、快照失败 fail-closed 不用 token 旧角色、停用用户仍走 DB 直读）；`GormSource` PG + MySQL 双库真库（自建夹具含软删角色跳过）；main_wiring 装配断言。三次反向验证（不注入快照 / 失败降级空角色 / Invalidate 不删）全部变红并撤销。auth 18 包 + admin 7 包 build/vet/test + 跨模块编译全绿。

---

### 4.30 已完成：集中式鉴权落地，auth-service 成为唯一鉴权入口（2026-11-29）

**背景**：§3 服务边界写明 auth-service 负责「策略执行」，但此前资源鉴权（RBAC+ABAC Enforcer）实际跑在 admin 进程，auth-service 只回答 token 有效性。用户确认最初的集中鉴权设计：登录跳通用登录页由 auth-service 认证；所有 app 的资源请求经 auth-service 鉴权；admin 只负责管理 CRUD + 策略变更广播。本轮据此纠正边界。

**架构**：

- **auth-service**：新增 gRPC `Authorize(token, tenant_id, resource, action, org_id, attrs)` → `(allowed, user_id, tenant_id, policy_version, error_code)`。**请求无 user_id 字段**——身份只从 token 解析，任何 app 都无法伪造。顺序为 验签 → 租户一致性 → 准入 → `UserActive` DB 直读 → RBAC+ABAC Enforce。
- **策略快照**：新增 `internal/policysnapshot`，`GormSource` 实现 rbac 四个只读 Store 接口（策略表由 admin 写、auth 只读，两服务共用同一 DB）；`rbac.Enforcer` 加载进内存，30s TTL + MQ `policy.changed` 每实例独立消费组失效；判定失败 503 fail-closed，策略不放行是 `allowed=false` + 空 error_code（区别于系统错误）。
- **admin**：`WithABAC` 的 checker 从本地 Enforcer 换成 `GRPCAuthorizer`（从 ctx 取已验签 token 调 Authorize）；`WithAuth` 把 token 存入 `CtxToken` 供下游复用。删除本地 `GormPolicyStore` / Enforcer / `SnapshotFreshness` / MQ 失效订阅；ABAC 策略 CRUD 与 `PolicyEventPublisher` 广播保留。
- **§4.29 的 `rolesnapshot` 已被本轮替换**：它的 `RolesFor` 走 Casbin 组织作用域，会漏掉组织级绑定（superadmin），且只做角色映射不做 Enforce。现 `ValidateToken` 角色回到 `StateReader.RolesForUser` DB 直读（按 userID 查全部绑定），策略快照专职 `Authorize`。

**关键不变量**：

- 用户启用状态（`users` 表，auth 自有）不走策略快照，仍 DB 直读——"停用立即生效"是已验证保证，不随策略内存化退化为最终一致。
- 调用方传入的 `subject` 不进入 Authorize 请求；内置 ABAC 属性（user.id / tenant.id / org.id / resource / action）由 rbac 引擎强制覆盖，客户端同名 key 无效。
- auth-service 无持久状态、可水平扩展：新实例自行加载策略，MQ 广播保证所有副本失效；热路径多一跳 gRPC 的延迟与负载由用户确认可接受。

**验证**：Authorize handler 6 条（token 身份/租户不一致/停用即时/策略失败 fail-closed/拒绝非错误/未装配 fail-closed）；GRPCAuthorizer 4 条（token 与 attrs 透传、四类 fail-closed、策略拒绝是干净 false）；middleware token 存储；策略快照真库端到端 Enforce（viewer 可 get users、不可 delete，PG+MySQL）；事件发布契约。三次反向验证（策略失败放行 / Authorizer 不取 token / middleware 不存 token）全部变红并撤销。auth 18 包 + admin 7 包 build/vet/test + 跨模块编译全绿。

---

### 4.31 已完成：单跳鉴权 + 角色内存化 + 启动种子（2026-11-29）

**1. 认证鉴权合并为一跳。** `WithAuth` 不再调 `ValidateToken`，改为一次 `Authorize(token, resource, action, org_id, attrs)` 拿回身份、角色与判定结果；判定随 request context 下传，`WithABAC` 的 `ContextChecker` 只读不联网（校验 tenant/subject/org/resource/action 一致，缺判定或串用即 fail-closed）。`GRPCAuthorizer` 已删除。语义区分：认证/系统失败（error_code 非空）→ 401，策略拒绝（allowed=false + 空 error_code）→ 403。superadmin 平台端点门禁仍用响应带回的 roles 做"正"判定。

**2. ValidateToken / Authorize 的角色来源改为策略快照。** 此前因 `RolesForSubject` 走 Casbin 组织作用域会漏组织级绑定（superadmin 绑在 org 上），临时退回 DB 直读；本轮在 `rbac.Enforcer` 新增 `AllRolesForSubject`，直接读 `tenantSnapshot.bindings` 按 userID 收集全部角色（含 OrgID≠"" 的绑定、去重），不经组织作用域。`policysnapshot.RolesFor` 透出，`grpcserver.PolicyChecker` 扩展 `RolesFor`，ValidateToken 与 Authorize 均走它（未装配时退回 StateReader DB 直读，保持测试/本地装配）。TTL + MQ 失效与 Enforce 共用同一份快照，撤销角色最终一致生效。真库验证 org 级绑定可见。

**3. superadmin 下沉到 auth-service。** Authorize 在角色中命中 `superadmin` 即 `allowed=true` 短路放行，不依赖策略表就绪——这是引导期能创建首个租户/管理员的前提（此前必须人肉写 DB）。`/api/v1/tenants` 的 superadmin 门禁仍在 admin 侧用 roles 判定，两者一致。

**4. 启动种子（显式开关）。** admin-apiserver 设置 `IAM_SEED_FILE=<path>` 时读取 JSON 种子（`configs/seed.example.json`），单事务幂等创建 tenants / orgs / roles / users / permissions / role_bindings / role_permissions。按业务键（code / (tenant,code)）存在即跳过，重启不覆盖已有密码与策略；失败即退出不半途启动。`password_bcrypt` 优先，明文 `password` 仅开发用且打警告；跨租户写统一走 `db.System("seed")`。未设置环境变量时启动行为完全不变。仍无"内置硬编码 superadmin"——引导由显式种子文件承担，避免默认凭据。

**验证**：rbac 角色全集（含组织级绑定、去重、失效重载）、Authorize superadmin 短路与角色失败 fail-closed、policysnapshot RolesFor 真库（org 级 viewer 可见）、seed 幂等/事务回滚/密码校验真库、种子 superadmin 端到端可见；admin middleware 补 Authorize RPC 入参断言后反向验证丢 token 变红。四次反向验证（过滤 org 绑定 / 去掉 superadmin 短路 / 丢 token / 破坏幂等）全部变红并撤销。PG + MySQL 双库、auth 18 + admin 8 包 build/vet/test 全绿。

---

## 五、环境与常用命令

```bash
# 启动基础设施（PG + MySQL + Redis + RabbitMQ）
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d

# 全量验证（go.work 根目录不是模块，需逐模块跑）
cd D:/Code/projects/iam
for d in apps/admin-apiserver apps/auth-service apps/worker packages/cli \
         packages/go/domain packages/go/notify packages/go/platform \
         packages/go/proto packages/go/rbac packages/go/sdk; do
  (cd "$d" && go build ./... && go vet ./... && TEST_REDIS_ADDR=localhost:6379 go test ./...) || exit 1
done

# 重新生成 proto（已安装 buf/插件时）
cd packages/go/proto && PATH=/c/Users/10460/go/bin:$PATH buf generate

# 启动服务（PG + Redis）
cd apps/auth-service
DB_DRIVER=postgres DB_DSN="postgres://admin:Aa123456@localhost:5432/iam?sslmode=disable" \
REDIS_ADDR=localhost:6379 AUTH_ISSUER=http://localhost:8080 AUTH_ADDR=:8080 \
AUTH_GRPC_ADDR=:18090 go run ./cmd/auth-service

cd apps/admin-apiserver
DB_DRIVER=postgres DB_DSN="postgres://admin:Aa123456@localhost:5432/iam?sslmode=disable" \
REDIS_ADDR=localhost:6379 ADMIN_ADDR=:8081 \
AUTH_GRPC_ADDR=localhost:18090 \
IAM_SEED_FILE=../../configs/seed.example.json go run ./cmd/admin-apiserver
# 种子可选：不设置 IAM_SEED_FILE 则不跑；示例密码 ChangeMe123!（bcrypt），生产务必替换

# 启动 worker（默认 memory；跨进程用 rabbitmq/kafka）
cd apps/worker
DB_DRIVER=postgres DB_DSN="postgres://admin:Aa123456@localhost:5432/iam?sslmode=disable" \
MQ_DRIVER=rabbitmq RABBITMQ_URL="amqp://guest:guest@localhost:5672/" go run ./cmd/worker
# MQ_DRIVER=kafka KAFKA_BROKERS=localhost:9092 go run ./cmd/worker

# 镜像构建与 Helm 部署
docker build -f deploy/docker/Dockerfile.auth -t iam/auth-service:dev .
docker build -f deploy/docker/Dockerfile.admin -t iam/admin-apiserver:dev .
docker build -f deploy/docker/Dockerfile.worker -t iam/worker:dev .
docker build -f deploy/docker/Dockerfile.pages -t iam/pages-web:dev .
docker build -f deploy/docker/Dockerfile.migrate -t iam/migrate:dev .
helm lint deploy/helm/iam
helm install iam deploy/helm/iam -n iam --create-namespace -f deploy/helm/iam/values-private.yaml

# WebAuthn 真实仓储验证（需先执行 000003 迁移）
cd apps/auth-service
TEST_PG_DSN='postgres://admin:Aa123456@localhost:5432/iam?sslmode=disable' \
  go test ./internal/webauthn -run TestGormCredentialStoreIntegration
# MySQL：TEST_DB_DRIVER=mysql TEST_PG_DSN='root:iam_dev@tcp(127.0.0.1:3306)/iam?parseTime=true'

# 外部 IdP / SCIM 集成测试（需先执行 000004 迁移）
TEST_PG_DSN='postgres://admin:Aa123456@localhost:5432/iam?sslmode=disable' \
  go test ./apps/auth-service/internal/federation -run TestGormFederationIntegration
TEST_PG_DSN='postgres://admin:Aa123456@localhost:5432/iam?sslmode=disable' \
  go test ./apps/admin-apiserver/internal/repository -run TestSCIMTokenRepositoryIntegration

# 标准 SCIM 仓储集成测试（需先执行 000001~000005；PG / MySQL 双方言）
TEST_PG_DSN='postgres://admin:Aa123456@localhost:5432/iam?sslmode=disable' \
  go test ./apps/admin-apiserver/internal/repository -run TestSCIMStandardRepositoryIntegration
TEST_DB_DRIVER=mysql TEST_PG_DSN='root:iam_dev@tcp(127.0.0.1:3306)/iam?parseTime=true' \
  go test ./apps/admin-apiserver/internal/repository -run TestSCIMStandardRepositoryIntegration

# M3 端到端测试（PG + Redis 已启动且 000001~000009 已执行）
bash scripts/e2e-m3.sh
# 或：make test-e2e（需系统安装 make）

# Redis / MySQL 集成测试
TEST_REDIS_ADDR=localhost:6379 go test ./apps/auth-service/internal/webauthn ./apps/auth-service/internal/federation -run Integration
TEST_DB_DRIVER=mysql TEST_PG_DSN='root:iam_dev@tcp(127.0.0.1:3306)/iam_int_test?parseTime=true' \
  go test ./apps/auth-service/internal/federation -run TestGormFederationIntegration

# 前端本地开发（需先 corepack enable）
cd D:/Code/projects/iam
pnpm install
pnpm typecheck && pnpm build
pnpm --filter @iam/pages-web dev --host 127.0.0.1
# http://127.0.0.1:5173/login?tenant_id=t_test
```

- 本地凭据：PG 用户 `admin` 密码 `Aa123456`，库 `iam`；MySQL 容器为 root 密码 `iam_dev`（`docker-compose.yml` 的 `MYSQL_ROOT_PASSWORD`），库 `iam`；Redis 无密码。
- MySQL 镜像 `mysql:latest` 已在 `docker-compose.dev.yml` 覆盖。
- 找回密码 / MFA 相关 env：`SMTP_HOST`（空则用 `NoopMailer`，不发信）、`SMTP_PORT`（默认 587）、`SMTP_USER` / `SMTP_PASSWORD`、`SMTP_FROM`（默认 `noreply@localhost`）、`SMTP_TLS`（`true` 启用）、`PAGES_BASE_URL`（重置链接根地址，默认 `http://localhost:5173`）。MFA 密钥存 Redis，无新增 env。
- **console-web OIDC 联调（P2-7）**：三个进程——auth-service `:8080`、pages-web `:5173`、console-web `:5174`。console 的 env（`.env.local`）：`VITE_IAM_LOGIN_BASE=http://127.0.0.1:5173`、`VITE_IAM_AUTH_BASE=http://127.0.0.1:8080`、`VITE_IAM_TENANT=t-bootstrap`、`VITE_IAM_CLIENT_ID=console`、`VITE_IAM_REDIRECT_URI=http://localhost:5174/`。需在 t-bootstrap 注册 client `console`（seed `apps` 段或 SQL），其 `redirect_uris` 必须精确包含 `VITE_IAM_REDIRECT_URI`。流程：console 顶栏点「未登录」→ 跳 pages-web 登录 → 授权回调回 console 根路径 → `completeLogin()` 校验 state + 换 token → 顶栏变「已登录」；退出走 `end_session`。浏览器链路涉及跨域，需配 auth-service 的 `CORS_ALLOWED_ORIGINS`（含 5173/5174）。token 自动刷新由 SDK `TokenSession` 统一处理（临期刷新 / 并发单飞 / 轮换写回 / 401 重试一次），console 仅注入 localStorage 存储适配与重登回调；刷新失效返回 401、服务不可用返回 503，两类语义分开。

---

## 六、关键文件路径速查

| 功能 | 路径 |
|---|---|
| 架构文档 | `docs/ARCHITECTURE.md`（§17 记录了各模块实施状态） |
| 租户配置模型 | `packages/go/domain/tenant_config.go` |
| 租户准入（地域/fail-closed/新鲜度/失效） | `apps/auth-service/internal/tenantadmission/{admission,errors,source,gorm_source,memory_source,service,stub}.go` |
| React 提交事务（含 needs_mfa） | `packages/sdk-react/src/auth-transaction.ts`、`react.tsx`（设计见 `docs/frontend-data-modules-design.md`） |
| console-web 写入事务（返回值/机器码/明文） | `apps/console-web/src/write-transaction.ts`、`write-actions.ts` |
| 租户查询 seam（替代 Raw/Scoped） | `packages/go/platform/db/query.go` |
| needs_mfa 挑战（一次性消费） | `apps/auth-service/internal/mfachallenge/`（设计见 `docs/needs-mfa-design.md`） |
| 配置即时生效（版本对账，兼容/只读路径） | `apps/auth-service/internal/usecase/gorm_config_reader.go`（deprecated，见 §4.20） |
| 租户准入设计文档 | `docs/tenant-admission-design.md` |
| SSO Session | `apps/auth-service/internal/sso/session.go` |
| 双模式验证码 | `apps/auth-service/internal/captcha/{challenge,image_generator,behavior_generator}.go` |
| OIDC（jwx) | `apps/auth-service/internal/oidc/{keys,verify,flow}.go` |
| 一次性凭据（四态 + 契约测试） | `apps/auth-service/internal/onetime/`（设计见 `docs/security-modules-design.md`） |
| 主体凭据作废（revoke-before-write） | `packages/go/platform/credentialrevocation/`、`apps/auth-service/internal/credentialrevocation/`、`apps/admin-apiserver/internal/credentialrevocation/` |
| Token 即时撤销底层实现 | `apps/auth-service/internal/oidc/revocation.go`、`apps/auth-service/internal/handler/revocation_handler_test.go` |
| 找回密码 | `apps/auth-service/internal/passwordreset/{store,service}.go`、`internal/handler/router.go`、`apps/pages-web/src/pages/ResetPassword.tsx` |
| MFA 绑定与校验 | `apps/auth-service/internal/mfa/{totp,redis_secret_store}.go`、`internal/handler/mfa.go`、`packages/sdk-js/src/index.ts` |
| 会话签发（准入 + Cookie） | `apps/auth-service/internal/sessionissue/{issue,stub}.go`（设计见 `docs/session-issuance-design.md`） |
| 管理面撤销 gRPC 客户端 | `apps/admin-apiserver/internal/auth/revoker.go`（作废编排已上移到 credentialrevocation） |
| Gin Router（auth） | `apps/auth-service/internal/handler/{router,oidc_handler,captcha_router}.go` |
| Gin Router（admin） | `apps/admin-apiserver/internal/handler/router.go` |
| gRPC 协议与生成代码 | `packages/go/proto/{auth.proto,auth.pb.go,auth_grpc.pb.go}` |
| gRPC Server（权威校验） | `apps/auth-service/internal/grpcserver/{server.go,gorm_state_reader.go}` |
| gRPC Client 鉴权中间件 | `apps/admin-apiserver/internal/auth/middleware.go` |
| 主题与品牌 token | `packages/ui/src/index.ts` |
| 前端 SDK（品牌/认证/PKCE） | `packages/sdk-js/src/index.ts` |
| 托管页面 | `apps/pages-web/src/{App.tsx,styles.css,pages/,components/}` |
| 公开品牌/配置端点 | `apps/auth-service/internal/handler/public_router.go` |
| RBAC / 组织树继承 | `packages/go/rbac/{enforcer.go,org_inheritance_test.go}` |
| SDK / CLI | `packages/go/sdk/client.go`、`packages/cli/cmd/iamctl/` |
| 审计 / 通知 | `packages/go/notify/{audit,notifier}.go` |
| worker / 审计落库 / Webhook | `apps/worker/{cmd/worker/main.go,internal/consumer/}` |
| MQ 队列实现 | `packages/go/platform/mq/{memory,rabbitmq,kafka}.go` |
| Dockerfile / Helm | `deploy/docker/`、`deploy/helm/iam/` |
| 短信 Provider | `packages/go/platform/sms/{sms,aliyun,noop}.go` |
| WebAuthn 服务与存储 | `apps/auth-service/internal/webauthn/{service,store,redis_session,gorm_store,config}.go` |
| WebAuthn HTTP 端点 | `apps/auth-service/internal/handler/webauthn_router.go` |
| WebAuthn 前端 SDK / 页面 | `packages/sdk-js/src/index.ts`、`apps/pages-web/src/pages/Passkey.tsx` |
| WebAuthn 迁移 | `migrations/{postgres,mysql}/000003_webauthn_credentials.*` |
| 联邦认证服务 | `apps/auth-service/internal/federation/{service,providers,store}.go` |
| 微信/支付宝 Provider | `apps/auth-service/internal/federation/social_cn.go`、`packages/go/domain/federation.go` |
| 联邦 HTTP 端点 | `apps/auth-service/internal/handler/federation_router.go` |
| 标准 SCIM 服务端 | `apps/admin-apiserver/internal/scim/{router,errors,filter,schema,users,groups}.go` |
| 标准 SCIM 数据模型 / 迁移 | `packages/go/domain/scim.go`、`migrations/{postgres,mysql}/000005_scim_standard.*` |
| 标准 SCIM 仓储 | `apps/admin-apiserver/internal/repository/{scim_repository,memory_scim_repository}.go` |
| IdP/SCIM 管理端点 | `apps/admin-apiserver/internal/handler/federation_config.go` |
| IdP/SCIM 迁移 | `migrations/{postgres,mysql}/000004_federation_scim.*` |
| 配置加密 | `packages/go/platform/secret/secret.go` |
| 审查缺口清单（P0/P1/P2） | `docs/AUDIT-GAPS.md`（**待办单一真相源**，含设计依据、证据、验收标准、实现顺序） |
| 授权中间件编排 | `apps/admin-apiserver/internal/auth/rbac_middleware.go`（`authorize` 编排 / superadmin 放行 / org 注入） |
| 集中鉴权入口 / 策略快照 | `apps/auth-service/internal/policysnapshot/{snapshot,source}.go`、`internal/grpcserver/server.go`（`Authorize` / `SetPolicyChecker`）、`packages/go/rbac/enforcer.go`（`AllRolesForSubject`）；`apps/admin-apiserver/internal/auth/{middleware,decision,policy_events}.go`（单跳 Authorize + `ContextChecker`） |
| 启动种子 | `apps/admin-apiserver/internal/seed/seed.go`（`IAM_SEED_FILE`，幂等 + 单事务 + apps OIDC client）、`configs/seed.example.json` |
| JWKS 持久化（多副本共享签名密钥） | `apps/auth-service/internal/oidc/{key_store,keys}.go`、`migrations/{postgres,mysql}/000012_jwks_keys.*` |
| 策略变更编排（version 递增 + 广播） | `apps/admin-apiserver/internal/policychange/change.go`、`internal/repository/gorm_tenant_repository.go`（`BumpPolicyVersion`） |
| RBAC 角色/权限写端点 | `apps/admin-apiserver/internal/repository/rbac_admin_repository.go`、`internal/service/rbac_admin_service.go`、`internal/handler/rbac_admin_handler.go` |
| 策略快照预热 / 定时对账 / MQ 版本短路 | `apps/auth-service/internal/policysnapshot/{snapshot,reconciler}.go`、`packages/go/rbac/enforcer.go`（`EnsureLoaded`） |
| 敏感端点限流 / CORS | `apps/auth-service/internal/ratelimit/limiter.go`、`packages/go/platform/httpmiddleware/cors.go`、`packages/go/platform/response/response.go` |
| HTTP introspect（浏览器集中鉴权） | `apps/auth-service/internal/handler/introspect_handler.go`、`packages/sdk-js/src/index.ts`（`introspect`） |
| OIDC RP-Initiated 登出 | `apps/auth-service/internal/handler/end_session_handler.go`（Back-Channel 延后，见 §1.4） |
| Go SDK Authorizer | `packages/go/sdk/authorizer.go`、`examples/sdk-authorize/` |
| JS SDK token 自动刷新 | `packages/sdk-js/src/session.ts`（`TokenSession`：单飞 / 轮换写回 / 401 重试） |
| console-web OIDC 会话 | `apps/console-web/src/oidc.ts`（PKCE + 回调换 token + TokenStore 适配）、`api.ts`（经 TokenSession 请求） |
| gRPC TLS / 健康检查 / 容错 | `apps/auth-service/internal/grpcserver/credentials.go`、`apps/admin-apiserver/internal/auth/{credentials,health,resilient}.go` |
| ABAC 条件引擎与决策 | `packages/go/rbac/abac.go` |
| ABAC 存储 / 中间件 / 端点 | `apps/admin-apiserver/internal/repository/{abac_repository,memory_abac_repository}.go`、`internal/auth/rbac_middleware.go`、`internal/handler/abac_handler.go` |
| M3 E2E 测试 | `scripts/e2e-m3.sh`、`apps/auth-service/internal/{webauthn,federation}/e2e_test.go`、`apps/auth-service/internal/federation/social_cn_e2e_test.go`、`apps/admin-apiserver/internal/scim/e2e_test.go` |
| 代码体检与修复记录 | `docs/CODE-REVIEW-2026-11-29.md`（两轮：阻塞项 + 遗留项，含反向验证证据） |
| 登录锁定原子化（多实例） | `apps/auth-service/internal/lockout/{lockout,redis_store}.go`（`AtomicStore` + Lua：`CheckAndReset` / `RecordAndLock`） |
| 唯一索引排除软删行 | `migrations/{postgres,mysql}/000014_unique_exclude_soft_deleted.*`（PG 部分索引 / MySQL 生成列） |
| 唯一键排除空字符串 | `migrations/{postgres,mysql}/000015_unique_exclude_empty_keys.*`（JIT 开户无手机号/邮箱时可共存） |
| console RBAC live 数据 | `apps/console-web/src/api.ts`（`loadRoles/loadPermissions/loadBindings`）、`http-write-port.ts`（权限 code→id 映射） |
| seed 幂等 / 绑定跨租户校验 | `apps/admin-apiserver/internal/seed/seed.go`（回读真实 ID）、`internal/service/rbac_admin_service.go`（`SetEntityLookup`） |
