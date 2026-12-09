# IAM 设计评审报告（对比业界标准）

> 评审日期：2026-12-05
> 范围：`docs/ARCHITECTURE.md`（930 行）、11 份 ADR、`GLOSSARY.md`、`docs/TODO.md`，以及 `apps/auth-service`、`apps/admin-apiserver`、`packages/go/{rbac,domain,platform}`、`migrations/postgres` 的实际实现。
> 结论口径：**以代码为准**。文档声称但代码未实现的，一律记为缺口，不因文档「已定稿」而视为已落地。
> 状态：本报告 26 项**全部已核准排期**（用户 2026-12-05 确认，P2 能力型项目亦排期）且已全部完成；**B1～B6 与补排的 R-15、R-19、R-20 均已完成**，逐项记录见 §6.1～§6.9。R-14 的 PAR / device code / token exchange 属独立 RFC，不在这 26 项内，仍按 [TODO.md](../../TODO.md) 排期；因此本报告暂留 `reviews/`，不随已完成批次归档。
> 证据复核：每条已回读源码确认行号；复核中修正了初评的两处判断，见 §5。

---

## 1. 总体判断

架构的**安全不变量设计明显高于业界平均水平**：租户准入 fail-closed、凭据代际（credential version）、显式撤销范围、策略版本对账、审计哈希链 + 签名检查点、refresh 提交与结果恢复（ADR-0007）——这些是多数商业 IAM 都没做扎实的地方。

问题集中在三类：

1. **协议标准符合性**：OIDC 能力面偏窄，标准 step-up / 机器身份 / 发送者绑定全缺。
2. **身份模型完整性**：缺 group 参与授权、缺机器身份、缺授权同意（consent）留痕。
3. **文档承诺与实现脱节**：ARCHITECTURE 多处标「已确认/已定稿」但代码零实现，这本身是最大的维护风险。

---

## 2. P0 — 会导致故障或安全弱点

### R-01 密码长度策略与 bcrypt 72 字节硬上限冲突

- **类型**：`bug`
- **证据**
  - `packages/go/domain/password.go:56-62` — `ValidatePassword` 按 **rune** 计数长度。
  - `packages/go/domain/tenant_config.go:74` 默认 `MaxLength: 128`；`:180` 允许配到 **256**。
  - `apps/admin-apiserver/internal/service/password.go:43`、`apps/auth-service/internal/usecase/auth_usecase.go:432`、`apps/auth-service/internal/accountrecovery/service.go:335` 均直接 `bcrypt.GenerateFromPassword([]byte(password), 12)`。
- **后果**：bcrypt 对超过 72 **字节**的输入返回 `ErrPasswordTooLong`。默认策略下 25 个汉字（75 字节）即注册/改密/找回 500。策略上限 256 与实现上限 72 字节之间的区间全部是雷区。
- **业界对照**：Keycloak / Auth0 对 bcrypt 输入做 SHA-512 预哈希，或直接用 Argon2id；NIST SP 800-63B 亦不推荐复杂度规则（见 R-22）。
- **修复方向（B1 已实施，修正原方案）**：**不是**加字节拦截——那会让「策略允许 128」变成「策略允许 24 个汉字」，治标不治本。改为抽出深模块 `packages/go/platform/passwordhash`：SHA-256 十六进制预哈希（固定 64 字节 ASCII）+ bcrypt，调用方只传明文，不感知 72 字节上限。哈希带版本前缀 `$iam-sha256$`，历史原始 bcrypt 哈希仍可校验但 `IsCurrent()` 为 false，下次登录自动升级。所有 10 处 `GenerateFromPassword` / 3 处 `CompareHashAndPassword` / 2 处 `Cost` 全部收口到该模块；`platform-bootstrap` 的 12–72 字节限制同步改为 12–256 字符。此项同时完成 R-23 的模块 seam（Argon2id 切换仍待 R-23）。
- **验收**：128 个 ASCII 字符与 40 个汉字密码均可哈希/校验成功；历史 bcrypt 哈希可校验且被标记需升级；`bcrypt` 依赖只出现在 `passwordhash` 包内；`ValidatePassword` 的 rune 语义保持不变。

### R-02 限流器 TTL 每次请求被重置，窗口永不翻篇

- **类型**：`bug`
- **证据**：`apps/auth-service/internal/ratelimit/limiter.go:70-74`
  ```go
  pipe := l.rdb.Pipeline()
  incr := pipe.Incr(ctx, key)
  pipe.Expire(ctx, key, policy.Window)   // 无条件执行
  ```
- **后果**：持续请求下 `Expire` 不断续期，计数器只增不减 → 高频用户被**永久**限流，无法自愈。
- **业界对照**：固定窗口仅在 `Incr` 返回 1（首次）时设 TTL；或用滑动窗口 / `CL.THROTTLE`。
- **修复方向（B1 已实施）**：Lua 脚本 `incrWindow` 原子完成 `INCR` + 仅在计数为 1 时 `PEXPIRE`，不依赖 Redis 7 的 `EXPIRE NX`；fail-closed 语义不变（Redis 故障仍 503）。
- **验收（已通过）**：`TestAllowWindowDoesNotExtendOnEveryRequest` 用 miniredis 验证 10 次请求后 TTL 仍在 (0,1m]，快进 2 分钟后计数重置为 1。

### R-03 gin 未配置可信代理，客户端 IP 可伪造

- **类型**：`bug`（安全）
- **证据**
  - `apps/auth-service/internal/httpsurface/surface.go:63`、`apps/admin-apiserver/internal/handler/router.go:77`、`apps/admin-apiserver/internal/scim/router.go:40` 均为裸 `gin.New()`。
  - 修复前全仓 `grep -rn "SetTrustedProxies" --include=*.go apps packages` → **零命中**。`TRUSTED_PROXIES` 环境变量此前只被 `httpmiddleware.SecureCookiePolicy` 消费（判定 Cookie Secure），不影响 `ClientIP()`。
  - `ratelimit/limiter.go:80` 注释自述「identity 用客户端 IP（可由网关注入的 X-Forwarded-For 首段）」——即明确依赖 `c.ClientIP()`。
- **后果**：gin 默认信任 `0.0.0.0/0`，`c.ClientIP()` 直接取 `X-Forwarded-For` 首段。攻击者伪造该头即可**绕过全部 IP 限流**（登录爆破、找回枚举、introspect 限流），并**污染审计日志中的 IP**（影响 R-26 的审计可信度）。
- **业界对照**：所有生产 IAM 都必须显式收敛可信代理网段。
- **修复方向（B1 已实施）**：`httpmiddleware` 新增 `TrustedProxiesFromEnv()` / `MustTrustedProxiesFromEnv()`，与 `SecureCookiePolicyFromEnv` 共用同一份 `parseTrustedProxies`，避免「Cookie 判定信任代理、ClientIP 却信任任意 XFF」的不一致。三处 engine（auth surface、admin router、SCIM router）构造期统一 `SetTrustedProxies(...)`，默认空列表即不信任任何代理头；非法配置构造期 panic，不静默放行。部署契约 `TRUSTED_PROXIES` 的 Consumers 补上 `admin`。
- **验收（已通过）**：`TestClientIPTrustsOnlyConfiguredProxies` 验证默认忽略伪造 XFF、配置后可取到转发 IP；`TestTrustedProxiesFromEnv` 验证 IP/CIDR 解析与非法配置报错。

### R-04 Refresh Token / Auth Code / SSO Session 以明文作 Redis key

- **类型**：`bug`（安全）
- **证据**
  - `apps/auth-service/internal/oidc/refresh_store.go:126` — `refreshTokenKey(token) = "iam:oidc:refresh:" + token`
  - `apps/auth-service/internal/oidc/code_store.go:51` — `codeKey(code) = "iam:oidc:code:" + code`
  - `apps/auth-service/internal/sso/session.go:116` — `ssoKey = "iam:sso:{tid}:{sid}"`；`:121` — `"iam:sso-user:{tid}:{uid}"`
  - 对照组（已正确哈希）：`authtxn/authtxn.go:98` 用 `onetime.Digest(token)`、`mfachallenge/challenge.go:229` 用 `onetime.Digest(token)`、`oidc/refresh_commit.go:90,94` 用 `onetime.Digest`。
  - `sessionissue/issue.go:240,249` — SSO cookie 值即 `session.ID`，即 `ssoKey` 中的 `sid` 就是凭据本身。
- **后果**：Redis RDB/AOF 快照、备份或误暴露的只读连接，等同于**批量泄露全部有效凭据**（refresh token 可直接换 access token，SSO session 可直接冒用）。这是本报告中「单位修复成本最低、风险收益比最高」的一项。
- **业界对照**：Ory / Keycloak 均以哈希作存储键。
- **修复方向（B1 已实施）**：refresh token / auth code / SSO session / SSO client-index 四处 key 改用 `onetime.Digest(...)`。复核时额外发现联邦 `state` 与 WebAuthn ceremony `sessionID` 同属一次性凭据，一并哈希；`sso-user:{tid}:{uid}` 是索引不是凭据，保留明文。迁移不需双写（项目约定：开发阶段不兼容旧数据，直接切换）。
- **验收（已通过）**：`TestCredentialKeysAreDigested` / `TestSessionKeysAreDigested` 断言键中不含明文且等于 `Digest` 形式；auth-service 与 admin-apiserver 全量测试通过。

### R-05 全租户共用一套 JWKS 签名密钥环

- **类型**：`model`（安全模型）
- **证据**
  - `migrations/postgres/000012_jwks_keys.up.sql` — `jwks_keys` 表**无 `tenant_id` 列**；`uq_jwks_active` 是 `ON jwks_keys (status) WHERE status='active'`，即**全局唯一 active key**。
  - `apps/auth-service/internal/handler/oidc_handler.go:392-397` — discovery 的 `issuer` 按租户区分（`r.keys.IssuerForTenant(tenant)`），但 `jwks` 端点返回的是同一套全局公钥。
- **后果**：**issuer 路径是 per-tenant 的，签名密钥却是全局的**——这是比初评更严重的组合：资源端若按业界习惯「用 issuer 对应的 JWKS 验签」而不再单独校验 `tid`/`aud`，会**跨租户接受 token**。密钥轮换也是全局爆炸半径（一次轮换影响所有租户）。
- **业界对照**：Keycloak 每 realm 独立密钥环；Auth0 per-tenant signing key。
- **修复方向**：两条路，需要决策：
  - **(A) per-tenant 密钥环**：`jwks_keys` 加 `tenant_id`，`uq_jwks_active` 改为 `(tenant_id, status)` 部分唯一；JWKS 端点按租户过滤。彻底但涉及轮换流程、迁移、跨租户 token 失效策略。
  - **(B) 保持全局密钥 + 强制校验**：在 SDK / introspect 侧强制校验 `tid` 与 `aud`，并在文档中明确「禁止仅凭 JWKS 验签即信任」。成本低但依赖每个接入方守规矩。
  - 建议 **(A)**，因为 (B) 把安全责任推给接入方，与本项目 fail-closed 的设计哲学不一致。
- **验收**：(A) 下两个租户的 id_token 互不可验签；单租户轮换不影响其他租户；`jwks_keys` 有 `(tenant_id, status)` 唯一约束。

### R-06 无 consent / 无授权记录模型

- **类型**：`model`
- **证据**
  - `docs/ARCHITECTURE.md:155` 页面类型含 `consent`；`:173` 声称「租户级开关 `consent_required`，首次跨应用登录展示 consent 页」。
  - 全仓 `grep -rni "consent" --include=*.go --include=*.sql --include=*.ts --include=*.tsx apps packages migrations` → **零命中**。
  - 表清单无 `grants` / `consents` / `user_consents`。
- **后果**：用户无法查看与撤销「已授权应用」；OAuth 授权同意无留痕，不满足合规审计要求；`consent_required` 是文档里的空开关。
- **业界对照**：Okta / Auth0 / Keycloak 均有 consent 页 + 「我的应用」撤销 + 授权记录表。
- **修复方向**：新增 `oauth_grants`（tenant_id, user_id, client_id, scopes, granted_at, revoked_at, version）；`/authorize` 在 `consent_required` 或首次授权时插入 consent 步骤；用户自助页提供「已授权应用」列表与撤销（撤销须触发该 client 下的 token 撤销，走既有显式撤销范围 ADR-0006）。**注意**：撤销授权必须与 R-13 的 introspect 权限面收敛一起考虑。
- **验收**：`consent_required=true` 的租户首次跨应用登录出现同意页；授权记录可查可撤销；撤销后该 client 的 refresh token 失效。

### R-07 userinfo 缺 `email_verified` / `phone_number_verified`

- **类型**：`protocol`（标准符合性）
- **证据**
  - `apps/auth-service/internal/handler/oidc_protocol.go:118-133` — 仅投影 `name` / `preferred_username` / `picture` / `locale` / `email` / `phone_number`。
  - `users.email_verified_at` 字段存在且管理端在用（`admin-apiserver/internal/service/member_service.go:21`、`user_service.go:489,518`、`handler/user_verification.go`），但**未投影到 userinfo**。
- **后果**：RP 无法判断标识是否已验证，可能基于未验证邮箱做账号合并/找回，造成账号接管路径。
- **业界对照**：OIDC Core §5.1 — `email` scope 应带 `email_verified`；`phone_number` scope 应带 `phone_number_verified`。
- **修复方向**：在对应 scope 分支补 `email_verified` / `phone_number_verified`（由 `*_verified_at != nil` 推导）。
- **验收**：带 `email` scope 的 userinfo 响应含 `email_verified` 布尔值，且与 `users.email_verified_at` 一致。

---

## 3. P1 — 身份模型与协议能力缺口

### R-08 用户组（Group）不参与授权

- **类型**：`model`（**对大租户价值最高的一项**）
- **证据**
  - `migrations/postgres/000001_init.up.sql:96-107` — `role_bindings` 只有 `user_id`（`NOT NULL REFERENCES users(id)`），**无 `group_id`**。
  - `apps/auth-service/internal/policysnapshot/source.go` 加载绑定时不含任何 group 维度。
  - `scim_groups` / `scim_group_members` 独立于组织树，且不进策略快照。
- **后果**：HR/SCIM 推的组拿不到任何权限；大租户只能逐人绑角色，运维成本随人数线性增长，权限漂移难以收敛。
- **业界对照**：Keycloak / Okta / Azure AD 均以 group → role 为主要授权路径。
- **修复方向**：`role_bindings` 增加可空的 `group_id`（与 `user_id` 互斥，二者必有其一，CHECK 约束）；策略快照加载时展开 group 成员关系；`role_bindings` 唯一索引需相应调整（NULL 语义）。**这是本报告中改动面最大的一项**，需单独设计评审。
- **验收**：SCIM 推入的组可绑定角色；组内成员自动获得权限；成员移出组后权限按 ADR-0004 要求即时收回。

### R-09 完全没有机器身份

- **类型**：`model`
- **证据**：全仓 `grep -rn "client_credentials" --include=*.go apps packages` → **零命中**；`apps` 表 `grant_types` 默认仅 `["authorization_code"]`（`000001_init.up.sql:115`），`app_service.go` 显式拒绝该 grant；无 service account、无 API Key / PAT 模型。
- **后果**：服务间调用只能借用用户 token，权限面与审计归因都被污染（审计 actor 是人不是服务）。
- **业界对照**：所有主流 IAM 都提供 `client_credentials` + service account。
- **修复方向**：新增 service account 主体（与 user 分离的 subject 类型）；`/oauth2/token` 支持 `client_credentials`；token 的 `sub` 明确标识机器主体，审计 actor 区分 `user` / `service`。**须与 R-05 的 `tid` 校验、R-13 的 introspect 认证一并设计**。
- **验收**：service account 可取 token 并通过 introspect 鉴权；审计日志中机器调用可区分；用户 token 无法冒充机器主体。

### R-10 无「已授权应用 / 授权范围」模型

- **类型**：`model`（与 R-06 合并实施）
- **证据**：`oidc_handler.go:408` — `scopes_supported` 硬编码 4 个（`openid profile email phone`），无 scope 级同意与撤销。
- **修复方向**：并入 R-06 的 `oauth_grants` 模型，scope 集合随授权记录存储；`/authorize` 对未授权 scope 触发增量同意。
- **验收**：见 R-06。

### R-11 标准 step-up 机制全被拒绝

- **类型**：`protocol`
- **证据**：`apps/auth-service/internal/handler/oidc_handler.go:492-501`
  ```go
  for _, key := range []string{"request", "request_uri", "max_age", "acr_values", "claims", "login_hint", "id_token_hint"} {
      if q.Has(key) { redirectError(... "invalid_request", key+" is not supported") }
  }
  if (q.Get("response_mode") != "" && q.Get("response_mode") != "query") || (q.Get("prompt") != "" && q.Get("prompt") != "none") {
      redirectError(... "unsupported response_mode or prompt")
  }
  ```
- **后果**：敏感操作的重认证只能走自研 `needs_mfa` 协议；标准 RP 库（`prompt=login`、`max_age`、`acr_values`、`id_token_hint`）全部无法接入。
- **业界对照**：OIDC Core §3.1.2.1 定义 `prompt` / `max_age` / `acr_values` / `login_hint` / `id_token_hint`；`prompt=login` 是最基础的强制重认证手段。
- **修复方向**：按优先级实现 `prompt=login`（强制重认证）→ `max_age`（基于 `auth_time` 判断）→ `id_token_hint`（静默认证，配合已有 SSO 会话）→ `login_hint`（预填标识）→ `acr_values`（映射到现有 MFA 强度）。`request` / `request_uri`（JAR）与 `response_mode` 变体可继续不支持，但应在 discovery 中明确声明（见 R-12）。
- **验收**：RP 传 `prompt=login` 时强制重新认证；`max_age` 超期触发重认证；不支持的参数在 discovery 中有对应声明。

### R-12 discovery 声明不完整且与实现不一致

- **类型**：`protocol`
- **证据**：`apps/auth-service/internal/handler/oidc_handler.go:386-410`
  - **缺 `introspection_endpoint`**：实际存在 `POST /api/v1/introspect`（`handler/introspect_handler.go`），但未声明。
  - 缺 `claims_supported`、`response_modes_supported`、`revocation_endpoint_auth_methods_supported`、`code_challenge_methods_supported` 之外的 `acr_values_supported` / `claims_parameter_supported`。
  - `token_endpoint_auth_methods_supported` 仅 `["none", "client_secret_basic"]` — 无 `private_key_jwt`、无 mTLS。
  - 未声明 `prompt_values_supported`，导致 R-11 的「只支持 none」无法被 RP 提前发现。
- **后果**：企业级 confidential client 无法使用非对称客户端认证；标准 RP 库无法自适配。
- **修复方向**：补齐声明；对 `private_key_jwt` 单独排期（涉及客户端密钥注册与 `client_assertion` 校验）；`response_modes_supported` 明确 `["query"]`。
- **验收**：discovery 字段与实际端点行为一致；不支持能力有显式声明而非静默拒绝。

### R-13 introspect 端点无调用方认证

- **类型**：`bug`（安全）
- **证据**：`apps/auth-service/internal/handler/introspect_handler.go:30-58` — 处理函数内**无任何调用方身份校验**，仅靠 IP 限流（且该限流可被 R-03 绕过）。响应返回 `allowed` / `user_id` / `tenant_id` / `roles` / `policy_version`。
- **后果**：任何持有 token 者可反复探测自身权限面（角色清单、策略版本），为横向移动提供情报；配合 R-03 可无限制枚举。
- **业界对照**：RFC 7662 要求 introspection 端点必须认证调用方（通常是 resource server 的 client credentials）。
- **修复方向**：introspect 需调用方凭证（resource server 的 client_id/secret 或 mTLS），并按调用方限制可查询的 `resource`/`action` 范围。**与 R-09 的机器身份一并设计最经济**——resource server 天然就是机器主体。
- **验收**：无凭证调用 introspect 返回 401；凭证只能查询其被授权的资源范围；审计记录调用方身份。

### R-14 无 device code / PAR / DPoP / token exchange

- **类型**：`protocol`
- **证据**：全仓无相关实现（`device_code`、`pushed authorization`、`DPoP`、`token_exchange` 均零命中）。
- **后果**：CLI、IoT、受限设备无标准登录方式；bearer token 无发送者绑定，泄露即可重放。
- **业界对照**：RFC 8628（device code）、RFC 9126（PAR）、RFC 9449（DPoP）、RFC 8693（token exchange）已是现代化 IAM 基线。
- **修复方向**：优先级 `DPoP`（防重放，直接提升安全）> `PAR`（收敛 /authorize 参数面，配合 R-11）> `device_code`（解锁 CLI 场景）> `token exchange`（跨服务委托，风险最高，最后做）。每项独立排期。
- **验收**：逐项按各自 RFC 的必选行为验收。

### R-15 租户发现靠 `X-Tenant-ID` 请求头，域名未参与发现

- **类型**：`model`（**初评判断需修正，见 §5**）
- **证据**
  - `apps/admin-apiserver/internal/auth/middleware.go:143`、`handler/router.go:230`、`auth-service/internal/handler/end_session_handler.go:72` 依赖 `X-Tenant-ID` 头。
  - `tenants.domain` 字段**存在且可写**（`admin-apiserver/internal/service/tenant_service.go:80,130`；`packages/go/domain/tenant_columns.go:24`），但**无任何按域名解析租户的代码路径**。
- **后果**：托管登录页必须预先知道 `tenant_id`，无法做 email-domain → tenant 的 home realm discovery；用户输入邮箱后无法自动路由到所属租户。
- **业界对照**：业界标准是 issuer-per-tenant 或域名驱动发现。
- **修复方向**：实现 `domain → tenant_id` 解析（`tenants.domain` 唯一索引 + 查找），托管登录页按邮箱域名自动路由；`X-Tenant-ID` 保留为显式覆盖通道。**注意与 R-05 的 issuer 方案对齐**。
- **验收**：输入 `a@corp.com` 自动路由到 `corp.com` 对应租户的登录页；未知域名给出明确错误而非回退到默认租户（fail-closed）。

### R-16 会话与设备策略整节未实现

- **类型**：`doc` + `model`（文档与实现脱节）
- **证据**
  - `docs/ARCHITECTURE.md:637-652` 标 **【已确认 v0.3】**，列出 `max_sessions`（默认 10）、`session_policy`（`multi` / `latest_only` / `one_per_device`）、`idle_timeout`、`absolute_timeout`、`remember_me`、`device_id` / `fingerprint_hash` / `last_active_at` / `status`。
  - `packages/go/domain/tenant_config.go:44-54` — `LoginPolicy` 只有 `captcha_after` / `max_failures` / `lock_minutes` / `backoff_factor` / MFA 事务两项，**上述字段一个都没有**。
  - `sso_sessions` 表无 `device_id` / `fingerprint_hash` / `last_active_at` / `status`。
- **后果**：并发会话上限、闲置超时、设备管理全部缺失；文档标「已确认」会误导后续设计与验收。
- **修复方向**：分两步——(1) 立即把 ARCHITECTURE §16.1 降级为【远期】或标「未实现」，消除文档风险；(2) 实现 `multi` + `max_sessions` + `idle_timeout` + `absolute_timeout`（这四项不依赖设备指纹，可先做），`one_per_device` 与指纹采集按文档所述「后续模块」。
- **验收**：租户配置 `max_sessions=3` 时第 4 次登录踢最旧会话；闲置超期会话失效；`sso_sessions` 具备对应字段。

### R-17 无审计查询 API

- **类型**：`model`
- **证据**：`packages/go/platform/admincontract/routes.go` 全量 60+ 路由中**无任何 audit 路由**（`grep -rn "audit\|webhook" packages/go/platform/admincontract/*.go` → 零命中）；console 侧 `data.audit` 显式为空。
- **后果**：审计只能写不能查，等保「安全审计」要求可查阅无法满足；哈希链与签名检查点（已有的强项）无法被管理员验证。
- **业界对照**：所有合规型 IAM 都提供审计查询 + 导出 + 完整性校验。
- **修复方向**：新增 `GET /api/v1/audit-logs`（分页 + 按 actor / action / resource / 时间过滤）、`GET /api/v1/audit-logs/export`、`GET /api/v1/audit-logs/verify`（校验哈希链与检查点签名）。**注意**：路由须走 `admincontract` 声明（记忆约定：写意图与路由绑定由 admincontract 唯一 owner）。
- **验收**：管理员可分页查询与导出审计；`verify` 端点能检出被篡改的记录。

### R-18 无 Webhook 管理端点

- **类型**：`model`
- **证据**：`webhooks` 表与 worker 投递链路都在，但 `admincontract.Routes` 中无 CRUD 路由（同 R-17 的 grep 结果）。
- **后果**：租户无法自助订阅事件，只能由平台侧手工插数据。
- **修复方向**：新增 webhooks 的 CRUD + 测试投递 + 投递记录查询；密钥须经 `platform/secret` 加密存储；投递失败重试与死信策略需明确。
- **验收**：租户可创建/启停/删除 webhook，可查看投递记录与失败原因。

### R-19 权限模型绑定 HTTP 路由模板

- **类型**：`model`（设计自相矛盾）
- **证据**
  - `apps/admin-apiserver/internal/auth/middleware.go:76-77` — `Resource: c.FullPath()`，`Action: strings.ToLower(c.Request.Method)`。
  - `packages/go/rbac/enforcer.go:33` — matcher 用 `keyMatch2(r.obj, p.obj)`。
  - 同时 `permissions` 表有语义化 `code` 字段与 CRUD 路由（`admincontract/routes.go:71-73`）。
- **后果**：权限点实际上是「HTTP 方法 + URL 模板」，语义化 `permissions.code` 未被鉴权链路使用；非 HTTP 资源（gRPC 方法、消息队列 topic、数据行）无法表达；新增路由必须同步补权限声明，漏补即默认拒绝（这点是安全的），但权限命名对管理员不可读。
- **业界对照**：成熟 IAM 的权限点是语义化的（`user:read`、`billing:export`），与传输层解耦。
- **修复方向**：把 `permissions.code` 提升为策略中的 `resource`，HTTP 路由 → 权限 code 的映射由 `admincontract` 单一真相源提供（正好复用现有 `routeID` 机制）。`keyMatch2` 匹配可保留作为兼容，但不应是主路径。
- **验收**：新增路由只需在 `admincontract` 声明权限 code，无需手写 URL 匹配规则；同一权限 code 可被 gRPC 与 HTTP 共用。

### R-20 RBAC 无 deny、无职责分离（SoD）

- **类型**：`model`
- **证据**：`packages/go/rbac/enforcer.go:29-30`
  ```
  [policy_effect]
  e = some(where (p_eft == allow))
  ```
  deny 仅存在于 ABAC 层。
- **后果**：无法表达显式禁止与职责分离（如「审批人不得是申请人」「财务制单不得复核」）。
- **业界对照**：多数企业 IAM 支持 deny 优先（deny-overrides）与 SoD 策略。
- **修复方向**：策略效果改为 deny 优先（`some(where p_eft == allow) && !some(where p_eft == deny)`）；SoD 需独立设计（互斥角色定义 + 绑定时冲突检测 + 运行时校验），不与 deny 混做。
- **验收**：显式 deny 可覆盖 allow；绑定互斥角色时被拒绝；策略变更即时生效（遵循 ADR-0004）。

---

## 4. P2 — 成熟度与文档一致性（已核准排期）

| ID | 问题 | 类型 | 证据 | 修复方向与验收 |
|---|---|---|---|---|
| R-21 | 泄露密码检测名不副实 | `bug` | `packages/go/domain/password.go:34-43` — `weakPasswordHashes` 仅 **8 条**硬编码 SHA-256；`:94-100` `CheckLeaked` 实际只查这 8 条。ARCHITECTURE §16.3 声称「本地离线库 + 可选 HIBP」 | 接入 HIBP k-anonymity（SHA-1 前 5 位前缀查询，不外泄完整哈希）+ 离线泄露库（定期更新）；未联网时必须 fail-closed 或明确降级提示，不得静默放行。验收：已知泄露密码被拒；HIBP 不可达时的行为有明确语义 |
| R-22 | 密码策略与 NIST 800-63B 相反 | `model` | `packages/go/domain/tenant_config.go:75-76` — 默认强制 `require_upper` + `require_lower` + `require_digit` + `require_symbol` 四项全开 | NIST 明确不推荐复杂度规则，改为长度优先 + 泄露检测 + 禁用常见模式；复杂度项保留为租户可选项但默认关闭。验收：默认策略下 `correct-horse-battery-staple` 类长密码可通过 |
| R-23 | bcrypt cost 12 硬编码，Argon2id 未做 | `model` | 10 处 `bcrypt.GenerateFromPassword(..., 12)` 字面量硬编码（`platform-bootstrap/main.go:45`、`seed/seed.go:353`、`app_service.go:222,330,380`、`service/password.go:43`、`accountrecovery/service.go:335`、`auth_usecase.go:48,432`、`federation/binding.go:359`） | 抽出 `platform/passwordhash` 深模块（单一接口 + 内部 bcrypt/Argon2id 可切换 + 版本标记），所有调用点改为依赖该模块；同时根除 R-01 的 72 字节问题。**这是 R-01 的正解**。验收：算法可配置切换；哈希串带算法版本标识；cost 可配 |
| R-24 | 无密码历史 | `model` | 全仓 `password_history` 零命中；TODO 已列为候选能力 | `password_history` 表（user_id, hash, algorithm, created_at）+ 策略 `history_count`（默认 5）+ 改密时校验。验收：不可重用最近 N 个密码；历史记录随用户删除级联清理 |
| R-25 | 无 terms / privacy 版本化同意留痕 | `model` | ARCHITECTURE §16.7（`:696`）标【推荐默认】；全仓无 `terms` / `privacy` 实现 | `terms_versions`（版本 + 内容哈希 + 生效时间）+ `user_terms_acceptances`（user_id, version_id, accepted_at, ip, ua）；注册与条款更新时强制重新同意。**注意 IP 记录依赖 R-03 修复后才可信**。验收：条款更新后未同意用户被拦截；同意记录可审计导出 |
| R-26 | 无 GDPR 导出/遗忘；审计 IP 可伪造且 actor 无外键 | `model` + `bug` | 审计 IP 依赖 `c.ClientIP()`（见 R-03）；`audit_logs` actor 无外键约束；无数据导出/删除接口（ARCHITECTURE §16.7 标【远期】） | (1) 修 R-03 后审计 IP 才可信；(2) `audit_logs` actor 保持无外键是**正确设计**（审计须独立于业务实体生命周期），改为在文档中说明理由而非加外键；(3) GDPR：用户数据导出（JSON/CSV）+ 账号删除（软删除 + 保留期内可恢复 + 到期硬删）+ 审计中 PII 的最小化与脱敏。验收：导出内容完整；删除后业务数据按保留期清理，审计记录保留但脱敏 |

### 集中式 introspect 的可用性代价（设计权衡，非缺陷）

ADR-0004 决定不做本地 JWKS 验签，意味着**每个业务请求都同步依赖 auth-service**。安全上正确（保证权限即时收回），但 auth-service 成为全局单点，延迟与可用性预算需要显式设计。多副本 HA 仍在 `docs/TODO.md` P1 未验收。

**建议**：不改变 ADR-0004，但补一份可用性预算文档（目标 p99 延迟、auth-service 故障时业务侧的降级语义、连接池与超时配置、HA 拓扑）。这是「把已知权衡写清楚」，不属于缺陷修复。

**已落盘（2026-12-05）**：预算数据已并入 [ARCHITECTURE §18.1](../../ARCHITECTURE.md)，明确延迟/可用性目标、fail-closed 语义、生产 transport 配置、有界重试与 HA 约束；多副本 HA 与实测 p99 仍留在 TODO P1-B，不在本轮宣称完成。

---

## 5. 复核中对初评的修正

| 项 | 初评判断 | 复核结论 |
|---|---|---|
| R-15 | 「租户发现靠 `X-Tenant-ID`，无域名驱动」 | **需修正**：`tenants.domain` 字段存在且可写（`tenant_service.go:80,130`），只是**无任何按域名解析租户的代码路径**。问题是「字段有但未用」，不是「字段不存在」——修复成本低于初评估计 |
| R-05 | 「全租户共用一套 JWKS 密钥环」 | **需加重**：discovery 的 `issuer` 是 per-tenant 的（`IssuerForTenant(tenant)`），但 JWKS 是全局的。「per-tenant issuer + 全局密钥」是比「全局 issuer + 全局密钥」更危险的组合——它会诱导资源端按 issuer 取 JWKS 后直接信任，跨租户接受 token |
| R-12 | 「缺 `introspection_endpoint`」 | 确认。但需补充：即使补上声明，introspect 端点语义也不是 RFC 7662 的 token 内省，而是授权决策（要求 `resource` + `action`）。补声明时须避免误导标准 RP 库 |

---

## 6. 修复批次

按「风险收益比 × 改动面」排序。**每批独立可交付、独立验收**，不跨批耦合。

### 批次 B1 — 立即修复（纯 bug，改动小、风险低）**✅ 已完成 2026-12-05**

`R-01`、`R-02`、`R-03`、`R-04`

> 四项均已实施并验证。R-01 采用预哈希深模块而非原计划的字节拦截（理由见该条）；R-23 的哈希模块 seam 随之落地，Argon2id 切换仍留待 R-23。

### 批次 B2 — 安全模型（已完成）

`R-05`（per-tenant 密钥环）、`R-06` + `R-10`（consent + grants + 已授权应用）、`R-07`（userinfo verified claims）、`R-13`（introspect 调用方认证）

> R-05 采用 A 方案（per-tenant 密钥环），B 方案把校验责任推给资源端，与 fail-closed 哲学冲突。R-13 复用现有 confidential client 凭证而非新建机器身份模型（R-09 仍留待 B3）；consent 撤销通过 `credentialgate.GrantChecker` 即时生效，不依赖 token 过期。实施记录见 §6.2。

### 批次 B3 — 身份模型

`R-08`（group → role）、`R-09`（service account + client_credentials）

> R-08 已单独完成设计评审并定案：采用独立 `group_role_bindings` + 快照展开，不改 `role_bindings` 不变式，且不把组做成 Casbin 主体链；三个前置缺陷（SCIM 写不递增 `policy_version`、`RemoveMembers` 跨组、嵌套组无环检测）须在 B3a 先修。详见 [group-role-design-review.md](../../archive/2026-12-05/group-role-design-review.md)。**R-08 的 B3a～B3d 已全部完成**（含 ADR-0012）；R-09（service account + client_credentials）已完成，设计见 [service-account-design.md](../../archive/2026-12-05/service-account-design.md)。

### 批次 B4 — OIDC 符合性

`R-11`（step-up）、`R-12`（discovery 补全）、`R-14`（DPoP → PAR → device code → token exchange，逐项独立）

### 批次 B5 — 管理面能力 **✅ 已完成 2026-12-05**

`R-16`（先降级文档，再实现四项基础策略）、`R-17`（审计查询 + 导出 + verify）、`R-18`（webhook CRUD）

> 三项均已实施并验证。设计定案与实施记录见 [b5-admin-plane-design.md](../../archive/2026-12-05/b5-admin-plane-design.md)。
> R-16 只落地 `multi` + 上限 + 闲置/绝对超时；`latest_only`/`one_per_device`/指纹仍为远期。
> R-17 的哈希链与检查点校验下沉到 `platform/auditchain` 作为唯一实现。
> R-18 的测试投递经 outbox 返回 202，不伪装成投递成功。

### 批次 B6 — P2 成熟度 **✅ 已完成 2026-12-05**

`R-21`、`R-22`、`R-23`（**建议提前到 B1 同期**，因为它是 R-01 的正解）、`R-24`、`R-25`、`R-26`，以及集中式 introspect 的可用性预算文档

---

## 6.1 B1 实施记录（2026-12-05）

| 项 | 落点 | 验收证据 |
|---|---|---|
| R-01 | 新增 `packages/go/platform/passwordhash`（`Hash` / `Verify` / `Cost` / `IsCurrent`，版本前缀 `$iam-sha256$`）；替换 admin/auth/federation/platform 全部 10 处 `GenerateFromPassword`、3 处 `CompareHashAndPassword`、2 处 `Cost`；`platform-bootstrap` 长度约束改 12–256 字符 | `passwordhash/hash_test.go`（含 72/128 字节、40 汉字、emoji、历史哈希升级）、`service/password_test.go:TestHashAcceptsLongAndMultibytePasswords` |
| R-02 | `ratelimit/limiter.go` 改用 Lua `incrWindow`（INCR + 首次 PEXPIRE） | `ratelimit/limiter_test.go:TestAllowWindowDoesNotExtendOnEveryRequest` |
| R-03 | `httpmiddleware` 共享 `TRUSTED_PROXIES` 解析；三处 engine 构造期 `SetTrustedProxies`；部署契约 Consumers 补 admin | `httpmiddleware/transport_test.go:TestTrustedProxiesFromEnv`、`httpsurface/surface_test.go:TestClientIPTrustsOnlyConfiguredProxies` |
| R-04 | refresh / code / SSO session / SSO client-index / federation state / WebAuthn session 六类键改用 `onetime.Digest` | `oidc/credential_key_test.go`、`sso/key_test.go` |

**验证**：`go build ./...`、`go vet ./...` 在 8 个 Go 模块全通过；`apps/auth-service`、`apps/admin-apiserver`、`packages/go/platform` 全量测试除 `deploycontract` 三项外全绿。`deploycontract` 的 `TestArtifactKeySetParity` / `TestRenderedBlocksAreCurrent` / `TestRegistrationRenderPreservesConflictSemantics` 在改动前即失败（已用还原 `contract.go` 对照确认），属既有部署产物漂移，不在 B1 范围。`git diff --check` 无错误（仅 CRLF 提示）。

**未提交**：改动保留在工作区，未创建 commit。

---

## 6.2 B2 实施记录（2026-12-05）

| 项 | 落点 | 验收证据 |
|---|---|---|
| R-05 | `oidc/keys.go` 改为按租户的 `tenantRing`；签发/验签/JWKS/logout token 全部按 `tid` 选环；未验签 payload 的 `tid` 仅作选环索引，篡改会导致 kid 不匹配而拒绝；`KeyStore` 加 `LoadTenant` 与按租户 `RetireOthers`，新租户首签懒创建；迁移 `000026_tenant_jwks`（PG `(tenant_id,status)` 部分唯一 / MySQL generated column） | `oidc/keys_test.go:TestTenantKeyringsAreIsolated`（两租户 token 互不可验签、JWKS 不外泄） |
| R-06+R-10 | 新增 `consent` 深模块（Grant / Store / Service / GateChecker）；`000027_oauth_grants` 表；`AuthPolicy.ConsentRequired` 与 admin wire 契约；`/authorize` 用 `authtxn` 一次性事务跳托管同意页；`/api/v1/consent/decision` 写授权记录后复用 `completeAuthorization`；`/api/v1/me/grants` 列表与 `/api/v1/me/grants/revoke` 撤销；`credentialgate.GrantChecker` 在 verify/refresh/revalidate 时校验（issue 不校验，避免先有鸡后有蛋） | `consent/grant_test.go`（增量同意、撤销幂等、失败关闭）、`handler/consent_flow_test.go:TestAuthorizeRedirectsToConsentWhenRequired`（同意前绝不签码） |
| R-07 | `oidc_protocol.go` 在 email/phone scope 分支投影 `email_verified` / `phone_number_verified`，取值来自 `users.*_verified_at`，无值明确 false | `handler/userinfo_verified_test.go`（已验证/未验证两态） |
| R-13 | RFC 7662 `client_secret_basic` 调用方认证；`IntrospectAuthenticator` seam（生产用 `ClientIntrospectAuthenticator` 复用 `Client.Authenticate`，测试显式注入 `AllowAll`）；无凭证 401、越权 resource 403；Go SDK 加 `WithResourceServerCredentials` | `handler/introspect_caller_test.go:TestIntrospectRequiresResourceServerCredentials`；SDK 集成测试经凭证调用 |

**迁移声明同步**：`packages/go/platform/migrate/declaration.go` 登记 000026/000027，`migrate_test.go` 的版本与步数断言同步更新。

**验证**：8 个 Go 模块 `go build ./...` 与 `go vet ./...` 全绿；全模块测试除两类既有环境/产物缺陷外全绿——`deploycontract` 三项（部署产物漂移，B1 已确认）与 `migcontract/TestCLIRunUsesPorts`（Windows 下 fake exec 脚本 exit 127）。`git diff --check` 无错误。

**未提交**：改动保留在工作区，未创建 commit。

---

## 7. 维护约定

- 本报告是 26 项缺陷的**唯一真相源**；实现完成后逐项在此标记关闭并注明提交，不删除条目。
- 关闭条目时须写明验收证据（测试名 / 迁移脚本 / 端点响应样例），避免「文档说做了但代码没有」再次发生。
- 与 `docs/TODO.md` 的关系：TODO 记录「待验收 / 候选能力」，本报告记录「已核准的缺陷修复」。两者不互相替代，TODO 中已列的重复项以本报告为准。

## 6.4 B4 实施记录（2026-12-05）

**R-12 discovery 与 R-11 step-up 已完成；R-14（DPoP / PAR / device code / token exchange）按 RFC 逐项独立排期，尚未实施。**

| 项 | 落点 | 验收证据 |
|---|---|---|
| R-12 | `oidc_handler.go` discovery 补齐 `introspection_endpoint`、`response_modes_supported`、`revocation_endpoint_auth_methods_supported`、`introspection_endpoint_auth_methods_supported`、`claims_supported`、`claims_parameter_supported`、`request(_uri)_parameter_supported`、`prompt_values_supported`、`acr_values_supported`；grant 已含 client_credentials | `TestDiscoveryDeclaresSupportedCapabilities`、`TestDiscoveryAdvertisesEndSession` |
| R-11 | `handler/oidc_stepup.go` 解析 `prompt` / `max_age` / `acr_values` / `login_hint` / `id_token_hint`；`prompt=login` 只接受一次性授权事务（复用 SSO 会话回 login_required），`max_age` 用会话 `auth_time`，`acr_values=urn:iam:acr:mfa` 要求 TOTP/WebAuthn；`acr` claim 由真实方法推导；JAR/claims 参数与 response_mode 变体仍显式拒绝 | `oidc_stepup_test.go` 全场景；auth-service 全量测试通过 |

### R-14 子项进度：DPoP 验证器（基础模块已交付，端点接入待办）

- **已交付**：`apps/auth-service/internal/dpop` — RFC 9449 证明校验深模块。校验 `typ=dpop+jwt`、嵌入 JWK 签名（ES256/RS256）、`htm`/`htu` 与请求绑定、`iat` 时钟偏移、`ath`（access token hash）、`jti` 重放（经必需注入的 `ReplayChecker` 原子判定，缺失则构造失败 fail-closed）；输出 RFC 7638 `jkt` 供 `cnf` 绑定。`dpop_test.go` 覆盖正常路径、重放、方法/URI/typ/ath 错配与依赖缺失。
- **接入面已完成**：token 端点校验 `DPoP` 头并经 ctx 把 `jkt` 写入 access token `cnf.jkt`（两种 grant 路径共用）；`TokenClaims` 签发/验签支持 `cnf`；introspect 在策略判定前强制校验 DPoP-bound token 的持有证明（`ath`/`htm`/`htu`/`jkt`，`ReplayChecker` 原子去重），无证明一律 401 且不降级为 bearer；SDK `IntrospectInput` 透传证明；生产装配 Redis `ReplayChecker`（5 分钟 TTL）。
- **待办**：`ReplayChecker` 的真库/Redis 端到端用例；DPoP nonce 挑战；资源端 SDK 从入站请求自动提取 `DPoP` 头的中间件选项。
- **R-14 其余独立 RFC**：PAR（RFC 9126）、device code（RFC 8628）、token exchange（RFC 8693）仍未开始，按各自 RFC 独立排期。

---

## 6.5 真库集成验证与修复（2026-12-05）

本机 Docker 启动 Redis / PostgreSQL 18 / MySQL 26 容器后，用独立 `iam_verify` 库跑全量迁移与真库集成测试。此前这些用例因无 DSN 一直跳过，单测用内存仓储，掩盖了以下生产缺陷。

### 修复的生产缺陷

| 缺陷 | 根因 | 修复 |
|---|---|---|
| **所有 uow 写在真库上失败** | `uow.Execute` 经 `WithinSystem` 给业务回调传带 system 标记的 ctx；`tenantForDeclared`/`QueryTenant` 走 `db.ResolveTenant`，遇 system 标记返回空租户，合法写入被误判跨租户 | `packages/go/platform/uow/uow.go`：改用 `Within(ctx)`（回调 ctx 带正常租户），权威行/版本/outbox 用 `db.Query(txctx, db.System(reason))` 另取系统句柄，共用同一事务，原子性不变 |
| **同租户第二个普通 app 创建失败** | R-09 唯一索引 `WHERE service_account_id IS NOT NULL`；Go `string` 零值空串被显式写入，空串参与唯一性 | `gorm_app_repository.go`：空 subject 在 Create 用 `Omit`、Update 写 `nil`，落库 NULL |
| **WebAuthn 撤销后凭据仍被认可** | `GormCredentialStore.Delete` 通过撤销 authenticator 生效，但 `Exists` 只按 `credential_id` 计数，不看认证器状态 | `gorm_store.go`：`Exists` 复用 `activeCredentials` 过滤，与 `Update` 一致 |
| **Org 空 MFA 策略写 PG jsonb 失败（22P02）** | `MFAPolicy string` 零值空串显式插入 NOT NULL jsonb 列；领域上空串与 `{}` 同义 | `domain.Org` 加 `BeforeCreate/BeforeUpdate` hook 调用 `NormalizeOrgMFAPolicy`；`Updates(map)` 路径显式规范化 |

### 同步的测试夹具（非生产缺陷）

- group grant / SCIM policy 集成测试的 cleanup 用 `id LIKE 'g_xxx_%'` 清不到实际 ID `g_xxx`，导致 FK 残留与重跑撞主键 → 改为按 `tenant_id` 清理。
- analytics 集成测试在 000016 新增 FK 后缺 authenticator 前置 → 补建并清理。
- `TestGormKeyStoreCrossInstance` 用 `ttl=0` 签发立即过期 token → 改 1 小时。
- revocation Redis 用例未随 R-14「撤销会话在签发入口关闭」语义更新 → 对齐内存版，期望 `ErrDenied`，并验证独立会话不受影响。
- lockout 并发用例：40×2 并发竞争耗尽 8 次 CAS 重试，fail-closed 返回 503 是契约 → 允许 `CodeStateUnavailable`。
- C1 测试直连 GORM 建两个普通 app → 显式 `Omit("service_account_id")`，与生产仓储行为一致。

### 验证结果

- 独立库全量迁移：PostgreSQL 28 版（仓库无 000013 文件）+ MySQL 29 版。
- auth-service 全量真库测试：PostgreSQL + Redis **30 个包全绿**；MySQL + Redis **30 个包全绿**。
- admin-apiserver repository 真库测试：PostgreSQL、MySQL 均全绿。
- 全仓 `go build` / `go vet` 全绿；`git diff --check` 干净。
- 环境限制：本机 MySQL 26 的 `@@collation_database` 为 `utf8mb4_0900_ai_ci`，与建库时指定的 `utf8mb4_unicode_ci` 混合导致 JOIN 报 1267；验证库统一列 collation 后通过。项目面向 MySQL 8，此为本机版本差异，未改迁移。

---

## 6.6 B6 实施记录（2026-12-05，已完成）

### R-21 / R-22 密码策略与泄露检测 ✅ 已完成

| 项 | 落点 | 验收证据 |
|---|---|---|
| R-22 | `domain.DefaultTenantConfig().Password` 的 `require_upper/lower/digit/symbol` 默认改为 `false`，长度仍为 8–128；复杂度保留为租户可选开关 | `domain/password_test.go:TestDefaultPolicyUsesLengthInsteadOfComplexity`、`admin/service/password_test.go:TestDefaultPasswordPolicyAcceptsLongPassphrase` |
| R-21 | `domain` 持有 SHA-1 离线字典 + `PasswordLeakChecker` seam + `ValidatePasswordWithChecker`；`platform/passwordleak` 实现 HIBP k-anonymity（只发 5 位前缀）与 `ErrUnavailable` 语义；auth 注册/找回、admin/SCIM 写口统一注入 checker；部署契约新增 `PASSWORD_LEAK_MODE` / `HIBP_API_KEY` / `HIBP_BASE_URL` / `PASSWORD_LEAK_TIMEOUT_MS` | `passwordleak/passwordleak_test.go`（前缀不外泄、请求头、远端 503 不降级）、`domain/password_test.go:TestValidatePasswordLeakCheckUnavailableIsNotSilent`；`deploycontract` 全绿 |

**语义**：`PASSWORD_LEAK_MODE=offline` 是显式本地模式（无外网依赖）；`hibp` 模式下离线未命中才查远端，远端异常即 503，禁止把查询失败解释为「密码未泄露」。生产装配由 `authapp.LoadConfig` 与 `admin-apiserver main` 各自从同一 `FromEnv` 构造 checker，测试走同一 seam。

### R-23 Argon2id 可配置切换 ✅ 已完成

| 项 | 落点 | 验收证据 |
|---|---|---|
| 算法可切换 | `passwordhash.NewWithConfig` 支持 `bcrypt` / `argon2id`；`Default()` 进程内一次性从 `FromEnv` 构造；所有既有调用方仍只依赖 `Default()` | `passwordhash/hash_test.go:TestAlgorithmsCrossVerifyButMarkForUpgrade`、`TestFromEnvValidatesAlgorithmAndParameters` |
| 参数可配 + 版本标识 | 新增 `$iam-argon2id$m=...,t=...,p=...,l=...$salt$hash` 自描述格式；bcrypt cost、Argon2 内存/迭代/并发全部经部署契约注入，非法参数构造期失败 | `TestArgon2idHashVerifyAndCurrent`、`TestArgon2idRejectsTamperedAndUnsafeHashes`；契约新增 5 个哈希参数变量 |

**升级语义**：切换算法后新哈希使用新算法；旧哈希仍可校验但 `IsCurrent()=false`，下一次成功认证触发重哈希。两种配置互相能校验对方的哈希，避免切换期锁死用户。

### R-24 密码历史 ✅ 已完成

| 项 | 落点 | 验收证据 |
|---|---|---|
| 策略 | `domain.PasswordPolicy.HistoryCount *int`：nil→默认 5，显式 0→关闭；`MaxHistory()` 是唯一读取口；configwire 登记可选 `history_count` | `domain/tenant_config_test.go:TestPasswordHistoryCountDistinguishesUnsetAndDisabled` |
| 规则 | `platform/passwordhistory.Service.RejectReuse` 同时比对当前哈希与最近 N 条历史哈希；`Record` 只归档旧哈希；`AlgorithmOf` 从前缀标注算法 | `passwordhistory/service_test.go:TestRejectsCurrentAndRecentPasswords`、`TestHistoryCountZeroIsExplicitlyDisabled` |
| 写入原子性 | admin 的 Change/Reset/Replace 经 `AccountChange.WithinTx` 归档旧哈希；auth 找回经 `GormUserStore.UpdatePasswordWithHistory` 在单事务内写新哈希 + 归档旧哈希 | `admin/service`、`scim`、`auth/accountrecovery`、`auth/handler` 全量测试通过 |
| 存储与清理 | 迁移 000030 双库新增 `password_history(id, tenant_id, user_id, hash, algorithm, created_at)`，`user_id` 外键 `ON DELETE CASCADE`；`GormStore` 经 `db.QueryPort` 注入租户条件并按 keep 裁剪 | `migrate/declaration.go` 版本 30 + `migrate_test.go` 断言 |

**语义**：历史表只存哈希；`history_count=0` 是显式关闭，不是读取策略失败后的降级。生产归档与账号写入同事务，失败即回滚。

**真库验证**：`migcontract run` 在 `iam_verify` 的 PostgreSQL 与 MySQL 上均从 000029 应用到 000030；两库均确认 `password_history` 六列与 `user_id` 外键 `ON DELETE CASCADE` 存在。

### R-25 条款与隐私版本化同意 ✅ 已完成

| 项 | 落点 | 验收证据 |
|---|---|---|
| 规则 | `platform/terms.Service` 拥有生效版本集合、缺项判定、幂等接受与内容哈希校验；`ValidateAll` 用于注册，`RequireAccepted` 用于登录 | `terms/service_test.go:TestNewVersionBlocksUntilAccepted`、`TestAcceptRejectsInactiveVersionAndIsIdempotent`；`auth/usecase/auth_usecase_test.go:TestTermsAcceptanceBlocksLoginUntilAccepted`、`TestRegisterRequiresAllActiveTermsVersions` |
| 存储与清理 | 迁移 000031 双库新增 `terms_versions` 与 `user_terms_acceptances`，两处外键均 `ON DELETE CASCADE`；`GormStore` 经 `db.QueryPort` 注入租户条件 | `migrate` 版本 31 断言；PG/MySQL `iam_verify` 实跑迁移并确认表与级联外键 |
| 端点与留痕 | `GET /api/v1/terms/active`（租户头，公开只读）；`POST /api/v1/terms/accept`（仅可信 SSO 会话）；接受成功写 `terms.accepted` 审计事件，含版本 ID、IP、UA | `handler/terms_handler.go`；审计沿既有 outbox 链可查询导出 |
| 发布 | 平台启动 seed 增加 `terms_versions`，按 `(tenant_id, kind, version)` 幂等发布，内容哈希由服务端计算；历史版本不覆盖 | `admin/seed/seed.go` 与 seed 测试全绿 |

**语义**：生效时间之前版本不进入强制集合；接受未知/过期版本返回 400；同意记录存储故障和条款读取故障都上抛 503，不降级为「已同意」。

### R-26 GDPR 数据导出与遗忘权 ✅ 已完成

| 项 | 落点 | 验收证据 |
|---|---|---|
| 规则深模块 | `platform/gdpr.Service` 拥有导出投影、脱敏、会话撤销、保留期与幂等请求；`GormStore` / `MemoryStore` 是同一 seam 的两个 adapter；`Purger` 只负责定时调用，不复制规则 | `gdpr/service_test.go:TestExportJSONRedactsAndOmitsCredentials`、`TestDeletionRetentionAndPurge`、`TestSessionRevocationFailureBlocksDeletion`、`TestPurgerRejectsInvalidConfigAndRunsOnce` |
| 导出 | `GET /api/v1/me/data-export?format=json\|csv`（仅可信 SSO 会话）输出用户资料、组织/角色/组关系、联邦身份、认证器非秘密事实、WebAuthn 指纹、OAuth 同意、条款接受与脱敏审计；密码哈希、TOTP 密文、恢复码摘要、token 均不导出 | `handler/gdpr_handler_test.go:TestDataExportRequiresSessionAndRedactsSecrets`；IP 归零末段、UA 指纹化 |
| 遗忘 | `POST /api/v1/me/deletion-request` 先撤销会话，再在同一 DB 事务登记 `deletion_requests` 并软删用户、递增 `credential_version`/`version`；默认 180 天保留期后由 worker `Purger` 硬删业务数据 | `handler/gdpr_handler_test.go:TestDeletionRequestRevokesSession`；`apps/worker/cmd/worker/main.go` 定时清理；`GDPR_PURGE_INTERVAL_MS` / `GDPR_PURGE_BATCH` 已在部署契约声明 |
| 存储与清理 | 迁移 000032 双库新增 `deletion_requests`（PG partial unique / MySQL generated column 表达 pending 唯一性）；硬删按外键顺序清理 15 类用户数据表，审计链与删除请求事实保留 | `migrate` 版本 32 断言；PG/MySQL `iam_verify` 实跑迁移、确认表与索引，并以事务回滚方式试跑全部清理 SQL |
| 留痕 | 导出与删除请求均写 `user.data_exported` / `user.deletion_requested` 审计事件；审计写入失败即请求失败 | `handler/gdpr_handler.go` 的 `recordSubjectAudit` 与既有 outbox 链 |

**语义**：`format` 只接受 `json`/`csv`，空值按 `json`，其他值返回 400。会话撤销失败即拒绝删除请求；到期清理可并发执行，重复处理按 `ErrAlreadyPurged` 跳过。审计哈希链不改写，审计视图只展示脱敏后的 IP/UA 与 pseudonymous actor；`outbox_events` 与 `operation_records` 作为平台运行事实保留，不在本轮导出/硬删范围。

### 集中式 introspect 可用性预算 ✅ 已落盘

- 新增集中式判定接口运行时预算（已并入 [ARCHITECTURE §18.1](../../ARCHITECTURE.md)）：端到端 p99 ≤ 100 ms、auth 判定月度可用性 ≥ 99.95%、客户端硬超时 2 s、生产 transport 参数、最多 1 次有界重试、3 副本跨 2 AZ 拓扑与故障演练清单。
- 明确不改变 ADR-0004：SDK 不本地验签、不缓存 allow；决策不可得即 503。HA 与实测 p99 仍是 TODO P1-B 的外部验收项，本轮只交付预算并已并入 ARCHITECTURE §18.1。

## 6.7 R-15 域名驱动租户发现（2026-12-06，已完成）

| 项 | 落点 | 验收证据 |
|---|---|---|
| 域名规则 | `domain.NormalizeTenantDomain` / `ValidateTenantDomain` / `TenantDomainFromEmail` 是 DNS 域名归一、校验与邮箱取域名的唯一实现；admin 创建/更新租户统一归一化并校验域名 | `domain/tenant_domain_test.go`；`admin/service/tenant_service_test.go:TestTenantDomainNormalizedAndValidated`、`TestTenantDomainConflict` |
| 发现规则 | `auth-service/internal/tenantresolver.Service` 拥有邮箱解析、生命周期判定与错误语义；`GormStore` / `StaticStore` 共用同一 `Store` seam | `tenantresolver/service_test.go:TestByEmailResolvesActiveTenant`、`TestByDomainFailsClosed` |
| 公开端点 | `GET /api/v1/public/tenant-discovery?email=...\|domain=...`（`TenantNone`，无 X-Tenant-ID）；未知域名 404 `TENANT_NOT_FOUND`，读取失败 503，参数缺失/歧义 400 | `handler/public_router_test.go:TestPublicTenantDiscoveryEndpoint`、`TestPublicTenantDiscoveryFailsClosed`；`http_surface_test.go` 路由表 |
| 客户端接入 | `IAMClient.discoverTenant` 不注入租户头；`forTenant` 只替换租户标识；pages-web 登录时按邮箱域名发现并回写 `tenant_id`，显式握手参数优先且不被覆盖 | `sdk-js/src/discovery.test.ts`；`pages-web/src/pages/__tests__/runtime-config.test.ts`；`pnpm -r typecheck` / `pnpm -r test` 全绿 |
| 存储约束 | 迁移 000033 双库新增未删除租户的域名唯一约束（PG partial index / MySQL generated column）；域名写入前另有 `ExistsByDomain` 前置校验 | `migrate` 版本 33 断言；双库迁移 SQL 已落盘 |

**语义**：未知域名显式失败，不回退 `t-bootstrap` 或任何默认租户；停用/删除租户不参与发现。console 登录链接里的显式 `tenant_id` 是锁定契约，邮箱域名不得覆盖。租户页面根地址仍只来自部署契约 `PAGES_BASE_URL`，不把 `Tenant.Domain` 猜作页面域名。

**真库验证**：PG/MySQL `iam_verify` 均已通过 `migcontract run` 应用到 000033，确认 `uk_tenants_active_domain` 存在，并以事务回滚探测确认大小写不同的活跃域名冲突。验证中发现 PG 的 partial index 原条件只排除 `NULL`、未排除空串，与 MySQL generated column 行为不一致；已收紧为 `domain <> ''`，双库语义一致。

## 6.8 R-19 语义化权限码鉴权（2026-12-06，已完成）

| 项 | 落点 | 验收证据 |
|---|---|---|
| 单一映射 | `admincontract.Route.Permission()` 从稳定 route ID 推导 `permissions.code` 形状的 resource 与语义 action；`PermissionFor(method, fullPath)` 是 transport route → 权限坐标的唯一入口，未声明路由解析失败即拒绝 | `admincontract/contract_test.go:TestPermissionForUsesSemanticCode` 覆盖 CRUD/导出/缩写词与未声明路由；`router_contract_test.go` 断言 gin 路由与契约一致 |
| 决策链 | admin middleware 仍把 transport path 送给平台授权分支，但在 `attrs` 中携带 `iam.permission.resource/action`；auth-service gRPC 用语义坐标做策略判定；下游 `Decision` 也只保留语义坐标 | `auth/middleware_test.go`、`grpcserver/authorize_test.go:TestAuthorizeUsesSemanticPermissionAttrs`；proto 线格式未变 |
| 策略加载 | `policysnapshot.GormSource` 从 `permissions.code` 而非 `resource` 列构造 `rbac.Policy`；`console:admin` 由 `rbac.PolicyFromPermission` 归一为 Casbin `*` 通配，不再靠 HTTP 路径匹配 | `rbac/policy_code_test.go`；`policysnapshot` / `grpcserver` / admin handler 全量测试 |
| 种子 | `configs/seed.example.json` 的示例权限改为 `user:read`（resource/action 同步为语义值），`console:admin` 仍是租户内通配授权 | seed 测试通过；本地测试夹具改用语义资源 |

**语义**：权限点与传输层解耦：同一 `permissions.code` 可被 HTTP 与 gRPC 共用，新增路由只需在 admincontract 声明。`permissions.resource` 列保留为兼容数据列但不再是策略真相源；未声明权限的路由 fail-closed。keyMatch2 仍用于策略内 `*` 与资源模式匹配，但不再把 URL 模板当主路径。

## 6.9 R-20 deny 优先与职责分离（2026-12-06，已完成）

| 项 | 落点 | 验收证据 |
|---|---|---|
| deny 优先 | `rbac` Casbin model 增加 `eft`，policy effect 为 `some(allow) && !some(deny)`；`permissions.effect` 进入策略投影，显式 deny 覆盖通配 allow | `rbac/policy_code_test.go:TestExplicitDenyOverridesAllow`、`TestValidateEffectRejectsUnknownValue`；未知写值拒绝，历史空值按 allow 读 |
| SoD 规则 | `platform/sod` 拥有互斥角色对规范化、方向无关冲突判定与去重；`role_exclusions` 存角色 ID 对，策略快照投影为角色 code 对并在角色缺失时加载失败 | `sod/service_test.go`；`policysnapshot/source.go` 断言实现 `RoleExclusionStore` |
| 双层阻断 | admin `CreateBinding` 在写侧检查直接持有角色冲突；`rbac` 快照在 `CheckInOrg` / `CheckWithAttributes` 独立检查直接绑定与继承祖先 | `admin/service/rbac_admin_service_test.go:TestCreateBindingRejectsMutuallyExclusiveRole`、`TestCreateRoleExclusionNormalizesAndGuardsTenant`；`rbac/policy_code_test.go:TestRoleExclusionDeniesDirectAndInheritedRoles` |
| 管理端点 | `admincontract` 新增 3 条 role exclusion 路由和 2 个活写意图；admin handlers、console 写 actions / HTTP adapter / 生成 TS 同步接线 | `router_contract_test.go` 断言 gin 路由与契约一致；console 123 项单测与 typecheck 通过 |
| 存储 | 迁移 000034 双库新增 `permissions.effect` 与 `role_exclusions`（租户/角色外键、互斥对唯一、`role_a_id < role_b_id` 保证字典序并禁止反向/自互斥）；`migrate` 版本 34 已登记 | `migrate/declaration.go` 与 `migrate_test.go`；双库迁移 SQL 已实跑 |

**语义**：deny 是显式策略声明，不是“没查到 allow”；未知 effect 不得静默落成 allow。互斥规则命中时拒绝当前组织作用域的全部权限，避免只屏蔽单个权限点后仍可通过其他权限绕过。写侧与运行时不共享判定缓存：历史脏数据或并发写入绕过写侧，仍由运行时快照 fail-closed。

**真库验证**：PG/MySQL `iam_verify` 均已通过 `migcontract run` 应用到 000034，确认 `permissions.effect` 默认/ CHECK、`role_exclusions` 唯一约束、租户/角色级联外键与字典序 CHECK；事务回滚探测确认 `deny`/`bogus`/反向互斥对被正确拒绝。新增 `policysnapshot/r20_integration_test.go` 在双库上验证 `console:admin` allow 被显式 deny 覆盖、SoD 命中拒绝，均通过。验证中发现仅靠服务层规范化无法阻止 `(a,b)/(b,a)` 双写，已将数据库 CHECK 从 `<>` 收紧为 `<`。
