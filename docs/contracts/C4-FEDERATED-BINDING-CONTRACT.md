# C4 外部身份绑定契约（服务端已实现）

本文件记录 C4 已落地的服务端事实，供管理端/前端在 E1 接入。
规则来源：[ADR-0010](../adr/0010-explicit-federated-identity-linking.md)。它不是对整个 IAM 的验收声明。

## 1. 绑定键与来源命名空间

`identities` 的唯一键为 `(tenant_id, provider, source_namespace, external_id, status)`；
`external_id` 必须是 IdP 已验证的稳定 subject。`source_namespace` 由**配置**推导，
不接受请求参数：

| 适配器 | 命名空间 | 稳定标识 |
|---|---|---|
| OIDC | `oidc:<issuer>` | 配置中的 issuer，去掉尾部 `/` |
| SAML | `saml:<entity_id>` | 实体 ID |
| LDAP | `ldap:<url>\|<base_dn>` | 目录实例 URL 与 BaseDN，不用可变 DN |
| CAS | `cas:<base_url>` | 服务基址 |
| GitHub / 微信 / 支付宝 | `<type>:<app 或 api 标识>` | 应用/实例标识，支付宝沙箱单独命名空间 |

替换发行者或目录标识会产生新命名空间，旧 subject 不继承原绑定。
`metadata` 记录 `source_namespace`、`binding_method`、`credential_version`、
`state_fingerprint`、`nonce_fingerprint`、`actor_id` 与确认时间；state/nonce 只存 SHA-256
指纹，不存原文。`link_by_email` 即使为 `true` 也**必须忽略**：邮箱相同、甚至
`email_verified=true` 都不构成账号合并授权；域名/手机号验证状态由 `users.email_verified_at`
和 `phone_verified_at` 独立表达，资料变更不会自动升级为已验证。

## 2. 登录解析与 JIT

- 命中 `(provider, source_namespace, subject)` 的 `active` 绑定后才读取用户；
  用户必须属于同一租户、未删除且 `status=active`。停用/删除账号不因联邦登录被恢复。
- 未命中时返回 `404 NOT_FOUND`，不按邮箱回退。`jit_provisioning` 默认关闭；
  只有获准租户在 IdP 配置中显式开启，才在身份成功认证后创建账号。
- JIT 创建与绑定在同一事务；无本地密码、无组织成员、无角色授权。新账号不能把用户从未取得的随机密码算作可用本地认证因子；本地凭据需通过明确授权的恢复/绑定流程建立。邮箱或手机号已被任何
  既有账号占用时返回 `409 CONFLICT`，不接管账号；声明未验证同样不能绕过该检查。
- 旧数据在 000020 迁移中按当时配置回填命名空间；配置是密文或缺少稳定标识时留空，
  不会在新来源下命中，要求显式重新绑定。

## 3. 自助双向确认绑定

| 端点 | 输入 | 语义 |
|---|---|---|
| `POST /api/v1/federation/:key/link/begin` | SSO Cookie + `X-Tenant-ID`；可选 `return_to` | 从已验证会话取主体快照，建立 `purpose=link` 的一次性 state；不接受请求体指定的 user_id |
| `GET /api/v1/federation/:key/link/callback` | 外部 IdP 回调 `state` + `code` | 独立验证外部身份后写入绑定；**不签发会话 Cookie**；返回 `user_id` 与 `return_to` |
| `POST /api/v1/federation/:key/unlink` | SSO Cookie + `X-Tenant-ID` | 撤销当前账号在该来源的绑定为 `revoked`；最后一种登录方式不被移除 |
| `POST /api/v1/identity-mappings`（admin） | `user_id`、`provider_key`、`subject`、可选资料与验证声明 | 受控管理预置；来源命名空间由服务端配置推导 |

- 本地侧要求会话主体有真实方法、非过时 `auth_time`（项目选定 5 分钟）与当前
  `credential_version`；回调前重新确认用户仍有效且代际未变。外部侧必须完成该 IdP 的
  PKCE/nonce/签名校验。两侧缺一即不能写入绑定。
- 当前策略要求 MFA 的账号仍需用满足要求的会话发起绑定；`link` 状态与登录状态不可互换。
- 同一 `(provider, namespace, subject)` 不能绑到另一个用户；同一用户的同一来源也不允许
  自助改成另一个 subject（重绑走管理预置）。代际变化返回 `401`，近期认证不满足返回 `401`。
- 解绑前检查是否还有本地密码或其他 active 绑定；没有则 `409 CONFLICT`。

## 4. 管理预置与权限边界

`POST /api/v1/identity-mappings` 的生产路由在 admin-apiserver 的 RBAC/ABAC 中间件之下，
资源模板为 `/api/v1/identity-mappings`，必须存在明确授权策略才允许调用（默认拒绝）。
handler 还要求请求上下文中已验证的 `actor_id`；缺失时直接 `403`，不依赖 writer 自觉。
仓储写入时要求 actorID 非空、目标账号 active，记录 `binding_method=admin_prebind` 与 actor。
邮箱字段只是资料，不参与主体判定；停用账号不会被预置或 JIT 恢复。

## 5. 绑定错误状态

`platform/federation.APIError` 是绑定域错误状态的唯一映射，认证端与管理端都穿过它：

| 领域事实 | HTTP 状态 |
|---|---|
| `ErrMappingDenied` | 403 |
| `ErrAccountNotActive` | 404 |
| `ErrSubjectInvalid` / `ErrSourceInvalid` | 400 |
| `ErrLinkConflict` / `ErrEmailInUse` | 409 |

结构化 `*response.APIError`（含包装）原样透传，避免准入的 403 与存储故障的 503 被折叠成 401；
其他错误由各端点自行给出 fail-closed 的 503 文案。

## 6. 仍不属于 C4 的范围

- 外部保证到 MFA 的受控声明映射、外部属性变更后的策略重判仍按 ADR-0010/0008 在 D/G 验证。
- 身份绑定变更的 outbox/审计链与 Webhook 投递属 F1/F2；本批只把证据写入 `identities.metadata`。
- 自助绑定 UI、SDK 消费上述端点、管理端映射表单属 E1；真实外部 IdP/LDAP/SAML 与 Kafka
  属于 G 的独立验收。签名模拟 IdP 与真实提供方不互相替代。

## 7. 联邦认证完成

身份解析成功后仍经统一 `authcompletion` 检查当前账号、凭据代际与 MFA 策略，再交付会话。外部认证本身只记录 `fed`；强制 MFA 的重新认证响应、原继续地址和无本地方法处理见 [C2 §6](C2-AUTH-CONTRACT.md#6-统一认证完成模块)。新 JIT 账号没有本地密码；既有账号的凭据保持原值。

## 8. SAML IdP 发起单点登出（SLO）

覆盖范围：模拟 IdP 签名与本地存储/撤销 seam 回归；真实外部 IdP 对接与真实 Redis/多副本验收属 G。

- **会话来源绑定**：联邦登录签发 SSO 会话时，把 `provider_key`、配置推导的 `source_namespace`、IdP 已验证的 `NameID` 与 SAML `AuthnStatement.SessionIndex`（若有）固化进会话的 `federation` 字段；这些事实只用于 SLO 精确匹配，不参与 `identities` 绑定键，也不出现在 Cookie 或列表响应。本地密码会话不带该字段。
- **请求验签与重放**：`GET|POST /saml/:key/slo` 的 LogoutRequest 必须通过 IdP 元数据验签（HTTP-Redirect 查询签名或 POST 信封签名）；未签名、被篡改或缺少 `NameID` 的请求被拒绝。生产 SP 注入跨副本 Redis 重放缓存，按 Assertion / LogoutRequest ID 原子记录；同一请求重放被拒绝且不撤销期间新建的会话。
- **主体映射**：按已验证 `NameID` 查 `(tenant, provider, source_namespace, external_id, status=active)` 的活动绑定，再读取同租户未删除账号；不按邮箱回退、不触发 JIT。未找到绑定或账号不可用时按无目标幂等成功返回 LogoutResponse，不创建账号、不撤销会话。
- **撤销范围**：只撤销该租户内该用户、且会话来源与本次 `provider_key` + `source_namespace` + `NameID` 一致的会话。LogoutRequest 带 `SessionIndex` 时只匹配携带相同索引的会话；不带时撤销该身份在本租户的全部会话（多设备）。本地密码会话、其他 IdP/其他 subject 的会话与其他租户的会话不受影响。每个会话经 `SubjectRevocation` 以 `TargetSession` + `ReasonLogout` 权威撤销（不递增账号代际）。
- **失败语义**：会话索引读取失败或任一权威撤销关键步骤失败返回 `503 STATE_UNAVAILABLE`，不返回成功 LogoutResponse、不清理 Cookie、不触发通知；只有权威撤销成功后才响应 IdP。
- **Cookie 与通知**：浏览器没有 `iam_sso` Cookie 时仍完成服务端撤销；只有 Cookie 确实指向本次被撤销会话，或 Cookie 已对应不到存活会话（残留）时才清除；同一浏览器里其他有效会话的 Cookie 不清除。每个被撤销会话在本地撤销成功后触发 Back-Channel Logout 通知；通知失败不回滚已完成的撤销。
