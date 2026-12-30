# E2 登出与 Back-Channel 契约（服务端已实现）

本文件记录 E2 已落地的服务端事实，供 RP/SDK 接入。规则来源见
[ADR-0006](../adr/0006-explicit-revocation-scopes.md) 与
[C3 契约](C3-REVOCATION-REFRESH-CONTRACT.md)。它不是整个 IAM 的验收声明。

## 1. RP-Initiated Logout：`GET|POST /oauth2/end_session`

| 参数 | 规则 |
|---|---|
| `id_token_hint` | 已签名的 ID Token；按已验证 `aud` 或显式 `client_id`/`client_hint` 选客户端，三者冲突时 401。只作为会话提示，不作为账号级授权。 |
| `client_id` / `client_hint` | 都必须是已登记且 active 的客户端；`client_hint` 只是提示，不能替代验签。无 hint 时 `client_id` 必需，并从当前 SSO Cookie 会话取目标。 |
| `post_logout_redirect_uri` | 必须与所选客户端的 `post_logout_redirect_uris` 集合**逐字匹配**；同源但未登记的路径返回 400。不得含 fragment。 |
| `state` | 仅在有合法回调时回传，使用 `url.Values.Encode()` 保留 `&/#`/空格/中文完整往返；不信任请求中的重复值。 |

- 撤销目标来自已验证 ID Token 的 `sid`（会话）或 `jti`（单 Token），继续沿用
  C3 的 `TargetSession`/`TargetToken`；没有可信目标返回 400，不回退为全局下线。
- `sid` 是会话的公开句柄，不是 `iam_sso` Cookie 的值（见 [C2 §7](C2-AUTH-CONTRACT.md)）：
  ID Token、logout token 与设备列表的会话 id 同源，RP 只能把它当会话标识，
  不能当凭证使用。
- 只清除与本次被撤销会话相同的 SSO Cookie；其他浏览器/设备的 Cookie 不受影响。
  判定在撤销前完成（Cookie → 会话句柄），撤销后会话已删除无法再判定。
- 没有 `id_token_hint` 时要求 `client_id`、可信 `X-Tenant-ID` 与当前会话；会话存储故障返回 503，不降级为无认证登出。
- Discovery 新增 `backchannel_logout_supported=true`、`backchannel_logout_session_supported=true`。

## 2. Back-Channel 登记

管理端 `POST /api/v1/apps`、`PATCH /api/v1/apps/:id` 新增：

| 字段 | 类型 | 规则 |
|---|---|---|
| `back_channel_logout_uri` | string | 完整精确 URI；仅 https 且主机不得是 loopback/私有/链路本地/组播/未指定地址，禁止通配符、userinfo 与 fragment（含空 fragment 的尾部 `#`）；空串表示取消登记。 |
| `back_channel_logout_session_required` | bool | true 时没有可信 `sid` 就不发通知；PATCH 用显式指针语义，可关闭。 |

字段由 `AppService` 在登记/更新时按 `oidcpolicy` 校验；执行路径读取已登记值投递，不重新解释规则。迁移 `000021_backchannel_logout`
同时增加 PostgreSQL / MySQL 列。auth-service 的 `GormClientReader` 读取同一策略。

## 3. 通知生成、签名与重试

- 只在本地权威撤销成功后通知；通知失败不会让已撤销凭据重新有效。SAML IdP 发起的单点登出在按 [C4 §8](C4-FEDERATED-BINDING-CONTRACT.md) 完成权威会话撤销后，对每个被撤销会话复用同一通知机制。
- 目标不是租户内全部应用，而是 `sso.ClientIndex` 记录的**本次会话实际使用过**且仍 active 的已登记 RP；`id_token_hint` 所指客户端作为兜底。
- 每个 `(tenant, client, session, subject)` 派生稳定 `jti`；同一会话重复登出或投递重试不会生成分支事件，RP 必须按 `jti` 幂等删除本地会话。
- logout token 使用 auth 当前 RS256 密钥签名，JWKS 可验；claims：`iss`（含 `tid` 的租户 issuer）、`aud=[client_id]`、`sub`、`sid`、`jti`、`iat`/`exp`、`events` 含
  `http://schemas.openid.net/event/backchannel-logout`。不携带 `nonce`，也不携带 `token_use`，不能被当作 ID/Access Token。
- Redis 持久化待投/在途/失败队列：`iam:bc:pending`、`iam:bc:active`、`iam:bc:dead` 与
  `iam:bc:job:<jti>`。多 auth 副本通过 Lua 原子领取；领取超时后重新入队。
- 默认 5 次尝试、指数退避（基期 1 秒，可用 `BACKCHANNEL_RETRY_BASE_MS` 覆盖），
  只接受 RP 的 2xx；5xx/网络错误重试，最终失败进入 dead 集并把状态记为 `failed`。
  状态保留期由 `domain.MaxTokenRefreshTTL + 24h` 派生，覆盖租户可配置的最长 refresh 寿命。
- 这是通知语义，不替代 IAM 权威撤销；只有接入该通知并删除本地会话的 RP，或实时查询 IAM 的资源端，才能声称 RP 本地会话同步失效。

## 4. 未纳入本批

- 真实浏览器中的登出按钮与多标签页状态共享、自助联邦绑定 UI 属 G。
- 外部真实 IdP 的 SAML SLO 对接验收、Kafka 投递、消息审计链与完整通知 DLQ 运维界面属 F/G；协议与本地撤销事实见 [C4 §8](C4-FEDERATED-BINDING-CONTRACT.md)。
- 本批没有把本地登出成功等同于 RP 已处理通知；RP 本地会话关闭由登记并接入通知的测试 RP 验证。
