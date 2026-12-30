# C1 OIDC 接入契约

实施批次：C1；2026-11-30 开始，2026-12-01 续接。验收已于 2026-12-01 在真实 PostgreSQL/Redis 环境完成。

## 身份域和资源目标

AUTH_ISSUER 配置受控的外部根地址；RP 配置完整身份域 issuer，例如 http://localhost:8080/t/t-bootstrap。平台域使用 /t/p-platform。签发和验签始终按原身份域检查 issuer，管理目标租户不改变它。新 RP 使用身份域 Discovery，不把根地址 Discovery 当成业务租户 issuer。

| 路径（相对身份域 issuer） | 契约 |
|---|---|
| /.well-known/openid-configuration | 标准顶层元数据 |
| /.well-known/oauth-authorization-server | RFC 8414 AS Metadata，与 OIDC Discovery 共有字段同源 |
| /oauth2/jwks | 标准 JWK Set |
| /oauth2/par | RFC 9126 推送授权请求；默认只接受 `client_id + request_uri` 的 authorize |
| /oauth2/authorize | code、PKCE S256、精确登记回调、原 state/nonce |
| /oauth2/token | 标准顶层 TokenResponse / OAuth 错误 |
| /oauth2/userinfo | Bearer Access Token、当前身份与获准声明 |
| /oauth2/introspect | RFC 7662 顶层 `active` 响应；`client_secret_basic` 认证资源服务器 |
| /oauth2/authorize-check | 集中策略判定；与 gRPC Authorize 共用决策器，保留 envelope 成功响应。调用方只能判定自己登记 `resource_audiences` 内的 `resource`，被检查 token 必须属于调用方租户；越界返回 403，不回传身份事实 |

根 /oauth2 路径继续作为带身份域参数的入口；新 SDK 使用 /t/{tenantID}。Discovery/AS Metadata 的 revoke、end_session、introspection、PAR 端点都按当前 issuer 拼接，并有对应的 per-tenant 路由；完整撤销和登出语义分别属于 C3/E2。

JWKS 与签名密钥按身份域租户隔离。密钥生命周期运维入口为 `KeyManager.RotateKey`、`RevokeKey`、`PruneExpiredKeys`，`jwks_keys` 是跨副本权威事实：每次签发、验签与 JWKS 输出前复核该租户权威密钥环版本，版本变化时整体替换内存环（轮换后使用新 active，吊销/清理的 key 不再参与验签或输出 JWKS）；版本或密钥读取失败时 fail-closed，不退回旧内存密钥。该一致性不依赖 MQ 消息送达。

Access Token 有 at+jwt 类型、access 用途、client_id、scope 和资源 audience；ID Token 有 id 用途且 audience 为 RP。当前管理 RPC 的期望 audience 来自 AUTH_RESOURCE_AUDIENCE，默认 iam-admin；Userinfo 的期望目标固定为 iam-userinfo。前端参数不能修改验证器的期望目标。

authorize 的单个 resource 参数必须与客户端登记值逐码点精确相等，且 host 落在应用已验证域名下；默认 iam-userinfo，申请 iam-admin 必须由平台授权（不走域名验证）。不匹配返回 `invalid_target`。业务 audience 不再走静态白名单，且单次授权只签一个 audience。

业务 scope 是 OAuth 授权面：签发时按主体实际 RBAC 权限取交集（OIDC 内建 scope 与 IAM 内建 `console:admin` 保留），业务 token 的 scope 必须覆盖请求的权限坐标，否则 `SCOPE_INSUFFICIENT`。业务 scope 只能来自应用 active 权限点目录，未注册 scope 返回 `invalid_scope`。

「主体实际 RBAC 权限」与 `Authorize` 判定同源，不允许出现「判定拒绝但 scope 已签出」：`PermissionsForSubject` 按授权作用域（租户级与绑定涉及的组织及其继承子树）分别计算，生效角色上的 `deny` 策略只在该作用域内按与判定相同的 resource/action 匹配扣除对应权限码（全通配 `deny` 扣除该域全部业务权限码），组织 B 的 deny 不会抹掉组织 A 上允许的权限码；任一作用域允许的权限码进入签发集合。租户作用域命中互斥角色时不签发任何业务权限码。组织作用域内的互斥仍由该作用域的判定拒绝，不提升为全局拒绝。

## 客户端登记和执行

| 字段 | 当前规则 |
|---|---|
| client_type / token_endpoint_auth_method | public / none 或 confidential / client_secret_basic |
| secret_hash | confidential 的 bcrypt 校验值；不会返回给浏览器 |
| redirect_uris | 完整精确匹配集合，保留已登记查询参数；不允许 wildcard、fragment、userinfo；HTTP 仅允许开发 loopback |
| grant_types | authorization_code、refresh_token、client_credentials；client_credentials 必须 confidential + client_secret_basic |
| scopes | 默认 openid、profile；email/phone 必须明确登记并请求；业务 scope 来自权限点目录并按 RBAC 交集签发 |
| resource_audiences | 默认 iam-userinfo；业务 https URI 的 host 必须通过 RFC 9728 域名验证；iam-* 保留字需平台授权 |
| status | 每次授权、兑换、刷新和资源验证读取当前状态 |

两类客户端都必须提交 S256 和 43～128 字符的合法 verifier。PKCE 不替代 confidential 认证。client_secret_post、未实现的请求对象/保证/新鲜度参数以及不支持的 response_type/mode/prompt 被明确拒绝。普通交互认证事务及保证判断继续由 C2 实施。

兑换绑定原 client、身份域、回调与 PKCE；刷新记录保留原 scope、resource、回调、会话与 credential_version。错误 client、错误 secret 或当前配置缩减在消费前拒绝；两次轮换仍保留原登记事实。移除原 authorization_code/refresh_token grant、scope、resource 或回调均阻断刷新。不能从缺失事实的旧 code/refresh 补造新绑定。

应用 CRUD、管理权限和凭据生成/轮换页面仍属于 E1。受控 seed 可显式提供 scopes/resource_audiences，并继续跳过已有业务键；不会覆盖已有客户端配置。迁移默认没有授予管理 audience。已有管理 RP 需按明确客户端 ID 配置资源，不能以名字推断权限。

## 响应与 RP 校验

Token 敏感响应和错误使用 no-store / no-cache；请求错误使用 OAuth 顶层 error/error_description，invalid_client 为 401，当前权威状态故障为 503。authorize 只向已验证回调返回错误，并对成功/失败 state 使用同一种 URL 编码。

Userinfo 验证 Access 用途、Userinfo audience、openid scope、当前客户端、租户、用户、代际和撤销状态，返回当前用户资料。profile/email/phone 各自控制声明；不默认返回角色/组织，也不假定联系方式已验证。

JS SDK 使用标准 OAuth 解析，校验 ID Token 签名、issuer、RP audience、有效期和原 nonce；`authorizeURL()` 先把参数推送到 PAR，只返回 `client_id + request_uri`。浏览器 SDK 不再提供 `introspect()`：资源端鉴权由服务端用 `client_secret_basic` 调用 `/oauth2/authorize-check`。console 先比较原 state 并保存独立 nonce，再接受签发结果。托管页代理模式保留上游 state/nonce/challenge/resource，verifier 留在 RP。Go SDK 使用 client_secret_basic，可通过 AuthCodeURL/Exchange 的 nonce 参数绑定原事务；返回的 ID Token 由 Zitadel verifier 校验。

旧 JWT 缺少用途/类型/受控目标时拒绝；身份域 issuer 变化和缺失原授权事实的旧 code/refresh 要重新认证。C1 不增加或补造认证保证；auth_time/amr/acr、强制 MFA、非 SSO 事务属于 C2。

联邦 OIDC 适配器也始终携带原 nonce，通过 Go SDK 验证 ID Token，并将 Userinfo 的 sub 与已验证的 ID Token 主体比较。缺失 ID Token、错误 nonce 或主体不一致不能进入账号解析。外部身份绑定/JIT/邮箱合并规则仍属于 C4；本批的外部提供方验收是明确标注的签名模拟 IdP。

## 后续边界

C1 的读取预检不代表刷新已具备条件提交、family 撤销或 30 秒结果回取（C3）。end_session 已改用对应 RP 的 ID Token verifier，但精确独立登出回调、state、会话撤销范围、近期 hint 和 Back-Channel 仍按 E2 验收。真实浏览器、完整 UI、新应用管理、外部 IdP 与最终部署继续按 C2～G 推进。
