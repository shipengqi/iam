# C2 认证契约（服务端已实现）

C2 交付统一认证上下文、受限 MFA 首登/恢复、以及 SSO 关闭时的一次性授权事务。
本文件记录**服务端已落地的接口事实**，供 SDK/前端接入；它不是设计意图，
也不是对其他批次的验收声明。规则来源见 [ADR-0008](../adr/0008-unified-authentication-context.md)、
[ADR-0009](../adr/0009-mfa-authenticator-and-recovery-lifecycle.md)。

## 1. 认证事实模型

服务端只消费受控验证链路产生的证据：

| 事实 | 存储位置 | 说明 |
|---|---|---|
| 方法、认证时间、UV、凭据代际 | SSO Session（`methods`、`auth_time`、`uv`）、待完成事务、授权码、Token `amr`/`auth_time` | 方法值：`pwd`、`otp`、`webauthn`、`recovery`、`fed` |
| 用户实际拥有的因子 | `authenticators` 表（active 且未撤销） | 可用性，不证明本次验证过 |
| 当前策略 | 租户 `auth_policy` + `users.mfa_required` | 每次复用/签发前重新判定，不能用旧标记代替 |
| 受限状态 | `mfa_token` 事务（`purpose=enroll`） | 非终结动作（绑定）可读取；确认首码才终结 |

判定结果只有四种：`completed` / `needs_factor` / `needs_enrollment` / `needs_recovery`。
只有 `completed` 允许建立会话或签发授权码。

## 2. 登录端点

`POST /api/v1/auth/login` 与 `POST /api/v1/sso/login` 共用同一判定和交付路径。

请求体新增可选字段：

```json
{
  "identifier": "13800000001",
  "password": "...",
  "authorization": {
    "client_id": "console",
    "redirect_uri": "https://app.example/",
    "response_type": "code",
    "scope": "openid profile",
    "state": "...",
    "nonce": "...",
    "code_challenge": "...",
    "code_challenge_method": "S256",
    "resource": "iam-admin"
  }
}
```

`authorization` 必须与随后 `/authorize` 的参数逐项一致；`resource` 缺省与
`/authorize` 相同（`iam-userinfo`）。它只在租户关闭 SSO 时必需。

| 场景 | HTTP | `error.code` | 关键 details |
|---|---|---|---|
| 完成认证 | 200 | — | `user_id`、`expires_at`；SSO 开启时下发 `iam_sso` Cookie |
| SSO 关闭且完成认证 | 200 | — | `user_id`、`authorization_url`、`expires_in=300`；**不下发 Cookie** |
| 密码通过但还差因子 | 401 | `NEEDS_MFA` | `mfa_token`、`expires_in=300`、`purpose=login`、`available_factors` |
| 强制 MFA 但没有任何因子 | 401 | `MFA_ENROLLMENT_REQUIRED` | `mfa_token`、`purpose=enroll`、`available_factors` |
| 使用恢复码 | 401 | `MFA_RECOVERY_REQUIRED` | `mfa_token`、`purpose=enroll`、`available_factors` |
| 账号临时锁定 | 423 | `ACCOUNT_LOCKED` | 无：不向未认证调用方暴露账号存在性或精确解锁时间；管理员查看 `locked_until` 走 admin API |

`available_factors` 只列用户**实际拥有**且能推进本次认证的因子（`password`/`totp`/`webauthn`）。
只有 Passkey 的用户不会收到 `totp`。浏览器自行声明 `mfa_verified`/`amr` 等字段会被
严格 JSON 解析拒绝（400），不产生认证事实。

所有 JSON 端点共用同一个请求体上限（1 MiB）：超限返回 `400 VALIDATION_ERROR`，
`message` 为 `request body too large`；上限内但格式非法的请求仍返回
`invalid JSON body`。两者都不产生认证事实。

## 3. MFA 端点

- `POST /api/v1/auth/mfa/verify`：请求体 `{code, mfa_token?}`。
  - 有 `mfa_token`：按事务目的验证；成功且完成后交付凭据（会话或授权事务）。
  - 无 `mfa_token`：既有 SSO 会话 step-up，成功后**轮换会话**（签发新会话并回收原会话，旧 Cookie 立即失效，不影响同用户其它设备的会话）并把新证据写入其中；原 `auth_time` 不变。
  - 恢复码成功只进入受限恢复，不能升级会话为 MFA。
- `POST /api/v1/auth/mfa/enroll`：请求体 `{mfa_token?}`。可接受受限事务；
  绑定本身不终结事务、不产生凭据。已有 active TOTP 时只替换 pending，
  不撤销旧 TOTP/恢复码、不递增凭据代际；放弃重绑后旧因子仍可用。
  无 `mfa_token` 的会话路径要求近期真实认证（凭据代际、已验证方法、
  `auth_time` 在 15 分钟内且无未来偏移），否则 401 且 details 含
  `reauthentication_required=true`；受限首登/恢复事务不受会话窗口限制。
- `POST /api/v1/auth/mfa/confirm`：请求体 `{code, current_code?, mfa_token?}`。有 token 时终结
  受限事务；无 token 时要求 SSO 会话且同样校验近期真实认证。已有 active TOTP 时，
  会话路径必须同时提交当前 active TOTP 的 `current_code`；缺失或错误返回 400，
  旧认证器与恢复码保持不变。策略校验先于原因子消费；确认后在同一事务内撤销旧 active
  并轮换会话（代际只递增一次；原会话立即失效，其它旧代际会话记录一并清理）。首次会话绑定没有 active TOTP，不需要 `current_code`。

 `mfa_token` 是单一字段名：受限绑定、恢复、验证续试共用它，`purpose` 决定允许动作。
验证码错误时 400 的 `details.mfa_token` 是重签后的新 token，必须替换旧值。
Passkey 完成端点（`POST /api/v1/webauthn/login/finish`、`POST /api/v1/webauthn/register/finish`）
携带 `mfa_token` 时沿用同一重试语义：目的或租户归属不符在消费前拒绝（不销毁事务）；
断言/attestation 校验失败或基础设施临时故障返回原错误，并在 `details` 附带重签后的
`mfa_token` 与 `attempts_left`（尝试上限与一次性防重放不变，耗尽返回 401
`INVALID_MFA_CHALLENGE` 且不再发放 token）。客户端替换 token 后重新调用对应 begin
端点获取新的 ceremony 再重试 finish；受限首登/恢复事务重签时保留 `purpose=enroll`
与已确认方法（含 `recovery`），重试成功仍按原规则去除恢复码标记。

## 4. 授权端点

- `GET /oauth2/authorize?...&txn=<token>`（或租户路径 `/t/{tenantID}/oauth2/authorize`）：
  接受登录端点返回的授权事务。事务一次性消费，且 client、回调、`response_type`、
  scope/resource、state、nonce、PKCE 必须与请求逐项一致，否则按 OAuth 错误返回 400。
- 复用 SSO 会话时按**当前**策略重新判定：策略升级后旧密码会话返回
  `error=login_required`，不再签发授权码；`prompt=none` 无法交互时同样返回该错误。
- ID Token / Access Token 新增 `amr`（本次真实方法数组）与 `auth_time`（原认证时间，秒）。
  资源级保证要求的执行点仍属 D/G，本批只保证事实可信、可被下游消费。

## 5. SDK/UI 待接入（E1，不属于本批验收）

服务端契约已可用，但 `packages/sdk-js`、`packages/sdk-react`、`apps/pages-web`
尚未消费 `authorization_url`、`MFA_ENROLLMENT_REQUIRED`、`MFA_RECOVERY_REQUIRED`
和新增 details 字段。因此浏览器端在「SSO 关闭」或「平台账号首登」场景仍会显示错误，
必须以 E1 的前端/SDK 契约批次接入后复验。这不改变本批 API 层的验收结论。

## 6. 统一认证完成模块

- 密码、Passkey、MFA 和联邦入口通过 `authcompletion` 复读权威账号，检查主体/身份域、账号状态及原始凭据代际，再按当前策略与真实因子可用性决定是否完成。普通完成不替换原代际；只有已确认新认证器的路径允许显式代际转换。
- Passkey 凭据集变更（`POST /api/v1/webauthn/register/finish`、`DELETE /api/v1/webauthn/credentials/:id`）会递增账号凭据代际，响应同时下发轮换后的 `iam_sso` Cookie：调用方沿用原会话的 `methods` / `auth_time` / `uv`，只把代际换成变更后的权威值，旧口令随即作废。断言签名计数器未前进（`cloneWarning`）时返回 403 `FORBIDDEN`，不写回计数器，该 Passkey 需本人用其它方式登录后删除。
- Passkey 自助注册的已登录会话路径在 begin 与 finish 两阶段都要求近期认证（15 分钟窗口；过期返回 401 `UNAUTHORIZED`，details 含 `reauthentication_required=true`）、按用户计数的步进预算与独立 IP 限流（`webauthn_register` 窗口，begin/finish 共用，耗尽返回 429）。ceremony 绑定发起用户，跨账号 finish 返回 400 `VALIDATION_ERROR`；finish 将凭据写入、代际递增与 `webauthn.credential_registered` 持久审计放在同一事务提交，审计失败返回 503 且不留下凭据。受限首登/恢复（`mfa_token`）路径不受已登录会话规则限制。
- 本地密码未达到要求时仍使用既有 `NEEDS_MFA` / `MFA_ENROLLMENT_REQUIRED` / `MFA_RECOVERY_REQUIRED` 信封，并保留原授权绑定。验证器发现因子已不可用时，在复核账号/策略后进入受限绑定。
- MFA 完成严格保持“判定 → MarkVerified → 交付 → Clear”；交付失败后的已验证重试不重新消费 TOTP/恢复码。会话 step-up 也必须判定完成才签发，且不清理登录事务。携带 `mfa_token` 的 Passkey 完成流程（`login/finish`、`register/finish`）遵循同一顺序：判定完成后先固化已验证事实再审计/交付，审计或签发失败时同一 token 重试只补交付，不重新消费断言/attestation；交付成功后事务作废不可重放。
- ADR-0009 保持本地密码 + TOTP/安全密钥，或本次 UV Passkey。单独联邦身份、仅 UP Passkey 及联邦身份 + TOTP 不满足 MFA；需要改用本地密码认证或 UV Passkey时返回 401 `UNAUTHORIZED`，details 含 `reauthentication_required=true` 与实际可用的 `password` / `webauthn`，不发出无法完成的 OTP token。没有可用本地方法时返回 403 `FORBIDDEN`，要求身份管理员处理。
- 联邦回调的重新认证 details 保留经 state 校验的 `return_to`；未完成时不写 Cookie、不跳转到业务地址。LDAP 直接认证遵循相同完成规则；SSO 关闭的联邦入口仍在外部认证前拒绝。

## 7. 会话标识与设备管理

一个 SSO 会话有两个标识，接口层只能见到公开的那一个：

| 标识 | 值 | 出现位置 |
|---|---|---|
| 会话口令 | `iam_sso` Cookie 的值（32 字节随机） | 只在 `Set-Cookie` 与请求携带的 Cookie 里 |
| 会话句柄 | 独立生成的 16 字节不透明值 | Token 的 `sid`、设备列表 `id`、撤销范围、Back-Channel logout token 的 `sid`、gRPC `GetSession.session_id` |

- 句柄不能换取会话，口令不能当句柄用；两者不可互换。会话口令不进 Token claims、
  不进设备列表响应、不进 Redis（Redis 只保存口令的 SHA-256 摘要与句柄映射）。
- `GET /api/v1/sso/sessions`：身份只来自可信 SSO 会话，`id` 是句柄，`current`
  标记本次请求所用会话。响应中不出现任何会话口令。列表过滤旧凭据代际会话；
  同一请求只读取一次权威账号状态后比较各会话代际，账号停用/不存在不展示，
  权威状态或租户绑定不可确认时返回 503。
- `DELETE /api/v1/sso/sessions/:sessionID`：路径参数是句柄；不属于当前主体的会话
  返回 404，把口令当句柄提交同样 404。
- `POST /api/v1/sso/sessions/revoke-others`：保留本次请求所用会话，其余按句柄撤销。
- 撤销按 `TargetSession` 展开：`sid` 标记 + 会话删除。因 `sid` 是句柄，
  撤销标记与会话删除、Back-Channel 通知使用同一个值。
- gRPC `GetSession` 按句柄查询；资源端从 Token 的 `sid` 得到它，不持有会话口令。
- 升级说明：本次改动前签发的 Token 其 `sid` 是会话口令，且旧会话记录不含句柄，
  因此部署后旧会话读不到（等价于一次性全部失效，需重新登录）；Access Token
  最长存活一个签发周期。会话状态在 Redis，不涉及数据迁移。
