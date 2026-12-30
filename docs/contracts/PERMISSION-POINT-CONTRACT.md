# 应用权限点与资源受众接入契约

本契约定义第三方应用如何声明能力、让 scope 参与授权判定，以及如何为自定义 audience 完成域名验证。规则由代码中的 `scopecheck`、`appselfservice` 和 `platform/domainverify` 模块持有；本文只描述调用方必须遵守的 wire 契约。

## 1. 注册权限点

```http
PUT /api/v1/apps/{appID}/permission-points
Authorization: Bearer <本应用 client_credentials token>
X-Tenant-ID: {tenantID}
Content-Type: application/json
```

- 调用方的 `client_id` 必须等于目标应用的 `client_id`；不匹配与未知应用都返回 403，不暴露应用是否存在。
- 租户管理员可用用户 token 代注册，但必须持有 `app:update`。
- 清单是**全量替换**：消失的 code 变为 `deprecated`，重新出现的 code 回到 `active`，相同 `manifest_hash` 幂等。
- code 必须是 `resource:action` 形式的具体能力码；`*`、`orders:*` 等通配被拒绝。IAM 内建 `console:admin` 不参与应用注册。
- 注册权限点不等于授权：主体是否真正拥有该能力仍由 RBAC 角色绑定决定。

## 2. scope 参与判定

- OAuth token 的业务 scope 只能引用该应用 active 权限点目录中的 code；未注册 code 在授权/兑换阶段返回 `invalid_scope`。
- 授权码与 `client_credentials` 签发时，请求 scope 与主体实际 RBAC 权限取交集：`openid/profile/email/phone` 与 `console:admin` 保留，未授予的业务 code 从 scope 中消失，不拒绝整个授权。
- 资源端用 `/oauth2/authorize-check` 做集中判定时，带业务 scope 的 token 必须覆盖目标权限坐标，否则返回 `SCOPE_INSUFFICIENT`。
- 仅可信受众为 `iam-admin` 的 IAM 管理面 token 继续由管理面 RBAC 判定，不要求业务 scope；其他受众（含默认 `iam-userinfo` 与自定义资源受众）一律按业务资源要求 scope 覆盖，不能因 token 只含 OIDC 内建 scope 或业务 scope 在交集签发时被全部裁掉而跳过覆盖检查。

## 3. 发布 RFC 9728 元数据

应用需要在被验证域名的公开 HTTPS 端点发布：

```http
GET https://api.example.com/.well-known/oauth-protected-resource
Content-Type: application/json

{
  "resource": "https://api.example.com",
  "authorization_servers": ["https://iam.example/t/tenant-a"],
  "scopes_supported": ["orders:read", "orders:write"],
  "bearer_methods_supported": ["header"],
  "iam_challenge": "<IAM 签发的一次性挑战值>"
}
```

`resource` 必须与 `https://<domain>` 逐码点相等；尾斜杠、Unicode 归一化或 URI 归一化后的“等价”值都不通过。

## 4. 完成域名验证

```http
POST /api/v1/apps/{appID}/domains/{domain}/verify
Authorization: Bearer <本应用 client_credentials token>
X-Tenant-ID: {tenantID}

→ 202 {"status":"pending","challenge":"...","expires_in":86400}

GET /api/v1/apps/{appID}/domains/{domain}/verify-status
→ 200 {"status":"verified","verified_at":"...","expires_at":"..."}
```

- 域名必须是 ASCII 小写公网主机名；IP 直连、端口、路径、userinfo 与私网/云元数据地址全部拒绝。
- IAM 只发一次 GET，不携带内部凭据；响应必须是 `application/json`，正文不超过 64KB，超时 5 秒。
- DNS 解析后逐 IP 校验公网可达性，并用同一个 IP 建连，阻断 DNS rebinding；不允许跨域重定向，同域最多 2 次。
- 挑战值不匹配或 `resource` 不精确相等时验证失败，状态保持 `pending`，可重新申请挑战值。
- 验证通过得到 30 天有效期；到期复验失败进入 `expired`，7 天宽限后 `suspended`，不再为新 token 签发该 audience。
- 域名验证绑定「应用 + 域名」二元组；同一域名可被多个应用独立验证。

## 5. 登记 resource audience

```json
{"resource_audiences": ["https://api.example.com/v1", "https://api.example.com/v2"]}
```

- 默认 `iam-userinfo` 保留；`iam-admin` 等 IAM 内部 audience 需要平台授权，不走域名验证。
- 业务 audience 必须是绝对 `https` URI，无 query、fragment、userinfo；host 必须是该应用已验证且未 suspended 的域名。
- 运行时 `resource` 参数必须精确等于已登记值；不做 URI 归一化，不匹配返回 `invalid_target`。
- 无法提供公网 HTTPS 元数据端点的应用只能使用默认 audience；这是可接受的降级，不设人工审核兜底。
