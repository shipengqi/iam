# APP-BRANDING-CONTRACT.md — 应用级品牌契约

本文件记录已实现的应用级品牌外观契约。设计依据见 [ADR-0014](../adr/0014-app-level-branding-overlay.md)，现状与边界见 [ARCHITECTURE §20](../ARCHITECTURE.md#20-应用级品牌覆盖-2026-12-10)。判断当前行为以代码与测试为准。

## 1. 范围与权威源

- **租户品牌**（`tenant_brandings`）仍是品牌的事实主体：租户身份、组织名、版权、语言集合与登录策略入口只由它决定。
- **应用品牌**（`app_brandings`，迁移 000039）只保存一组稀疏外观覆盖；每行以 `(tenant_id, app_id)` 唯一，含草稿 `draft_json`/`draft_version` 与已发布 `config_json`/`version`/`published_at`。
- **合并规则唯一 owner** 是 `packages/go/platform/brandresolve`。公开端点、管理端预览、控制台编辑预览都调用它，不各自实现合并。
- **租户隔离**由 `db.BindTenant` + `db.QueryTenant` 强制，管理端与公开读取路径都不接受跨租户 app id。

## 2. 公开端点（未改路径与响应形状）

```
GET /api/v1/public/tenants/:tenant/branding?client_id=<optional>
```

- `client_id` 是**可选查询键**，只用于定位同租户下 `status = active` 的应用；URL 中任何品牌字段都不被采信。
- 响应仍是完整 `tenantbranding.Config`（`Envelope{data}` 包裹），**不携带** overlay、草稿、版本或来源标记；没有应用覆盖时与既有租户品牌响应一致。
- 解析顺序：租户已发布品牌 → 空白 `client_id` 直接返回 → 按 `(tenant, client_id)` 查 active 应用 → 查 `published_at IS NOT NULL` 的覆盖行 → 逐字段合并。
- **未知 client、停用应用、无已发布覆盖、空覆盖 `{}`**：均返回纯租户品牌，不报错。登录页照常渲染；客户端身份的权威拒绝仍发生在 `/oauth2/authorize`（`invalid_client`）。
- 租户品牌读取、应用/覆盖查询失败或已发布 JSON 损坏：`503 STATE_UNAVAILABLE` / `branding state unavailable`。不降级成“没配品牌”。
- 草稿写入不影响公开端点；只有发布后公开端点才变化。发布 `{}` 表示撤销覆盖，公开端点立即回落租户。

### 字段归属（应用可覆盖清单）

| 字段 | 应用可覆盖 | 规则 |
|---|---|---|
| `productName` | 是 | 非空字符串时覆盖；最多 80 字 |
| `logoUrl` / `faviconUrl` | 是 | 同源路径或 https 公网主机 URL；见 §5 |
| `primaryColor` | 是 | 必须 `#RRGGBB`；非法值读时回落、写时拒绝 |
| `login.copy[locale].headline` / `desc` | 是 | 按 locale 逐字段覆盖；空串视为未设置 |
| `tenantId` / `organizationName` / `copyright` / `locale` | 否 | 永远取租户值 |
| `login.showRegister` / `login.showForgotPassword` | 否 | 租户策略入口，永远取租户值 |

应用写入中出现上述“否”字段（含 `login.showRegister`）一律 `400`，错误信息指明“应用品牌不能覆盖该字段”，不静默丢弃。

### 合并细节

- `login.copy`：overlay 中出现的 locale 逐字段覆盖 `headline`/`desc`；未出现的 locale 保留租户文案；租户无 `login` 时按 overlay 构造。
- `primaryColor`：仅当覆盖值非空且格式合法时才覆盖，否则保留租户值。
- 其他外观字段：非空覆盖，空串/缺失保留租户值。
- `overlay` 为空时，合并结果与租户品牌深比较相等。

## 3. 管理端点

| routeID | 方法 | 路径 | intent | 权限码 |
|---|---|---|---|---|
| `getAppBranding` | GET | `/api/v1/apps/:id/branding` | — | `app:read` |
| `saveAppBrandingDraft` | PUT | `/api/v1/apps/:id/branding` | `APP_BRANDING_SAVE` | `app:update` |
| `publishAppBranding` | POST | `/api/v1/apps/:id/branding/publish` | `APP_BRANDING_PUBLISH` | `app:update` |

- 均为 tenant scope；未新增 seed 权限条目（`console:admin` 通配覆盖）。响应形状：

```json
{
  "overlay": { "productName": "…", "logoUrl": "…", "login": { "copy": { "zh-CN": { "headline": "…" } } } },
  "draftVersion": 2,
  "publishedAt": "2026-12-10T03:00:00Z",
  "resolved": { "tenantId": "…", "productName": "…", "login": { "…": "…" } },
  "verifiedDomains": ["cdn.example.com"]
}
```

- `overlay`：优先草稿（含空草稿 `{}`），无草稿时显示已发布内容；`publishedAt` 为空表示尚未发布。
- `resolved`：**编辑预览**，由 `brandresolve` 用当前草稿叠加租户品牌算出。草稿存在时它可能不同于公开端点返回值；公开端点只读已发布内容。
- `verifiedDomains`：该应用 `app_verified_domains` 中 `status = verified` 的主机名，供控制台显示“域名已验证”标记；读取失败只隐藏标记，不影响品牌读写。

### 写入与发布语义

- `PUT` 接受严格白名单 JSON（见 §2）；校验通过后与审计事实 `app_branding.draft_saved` 同事务写入草稿并递增 `draft_version`，**不修改已发布列**。
- `POST .../publish` 把当前草稿规范化后提升为已发布覆盖，记录 `app_branding.publish`；第一次发布 `version = 1`，之后每次发布递增。
- 没有草稿时发布返回 `409 CONFLICT` / `no branding draft to publish`；发布 `{}` 合法，语义为撤销应用品牌。
- 不递增 `tenants.policy_version`，不发 `branding.changed`，不触碰任何 CDN 通知：品牌外观不是授权事实。
- app id 不存在或不属于当前租户一律 `404 NOT_FOUND` / `app not found`，不区分两种情况，避免探测跨租户应用是否存在。

## 4. 错误语义

| 场景 | 结果 |
|---|---|
| 非白名单字段、非法颜色/URL/文案、未知 locale 或超长文案 | `400 VALIDATION_ERROR`，`details{field, reason}` |
| 无租户上下文 | `400 TENANT_CONTEXT_MISSING` |
| 应用不存在或跨租户 | `404 NOT_FOUND` |
| 无草稿发布 | `409 CONFLICT` |
| 品牌状态读取失败（公开端点） | `503 STATE_UNAVAILABLE` |
| 仓储/审计等未预期错误 | `500 INTERNAL_ERROR`，根因保留在服务层 |

## 5. Logo / Favicon URL 规则

`logoUrl` / `faviconUrl` 允许：

1. 同源相对路径：`/assets/logo.svg`（以 `//` 开头的协议相对 URL 不允许）；
2. HTTPS 绝对 URL：主机名走 `domainverify.ValidDomain`（ASCII 小写公网主机名），且**禁止** IP 直连、端口、userinfo、`data:`、本机/回环/私网/云元数据主机。

命中应用已验证域名（verified 且未 suspended）时，控制台显示“域名已验证”。v1 只做标记，**不强制**图片必须来自已验证域名；是否收紧见设计评审的待确认项。

## 6. 前端接线

- `@iam/sdk-js` 与 pages-web 在 `getBranding()` 上透传 `client_id`；无配置时不附加该参数。
- console-web 应用页通过既有 `write-actions` / `http-write-port` 调用三个管理端点；保存失败保留草稿且不显示成功。控制台只渲染 `resolved`，不自行合并字段。

## 7. 验收锚点

- `packages/go/platform/appbranding`、`brandresolve`：白名单/规范化、无覆盖时深比较、字段级回落、策略入口不被覆盖。
- `apps/auth-service/internal/handler/app_branding_public_test.go`：公开端点 `client_id` 透传、空参数等价、未知/停用应用回落、503 语义。
- `apps/admin-apiserver/internal/configwire/app_branding_test.go`：非白名单字段、URL 与颜色规则。
- `apps/admin-apiserver/internal/service/app_branding_service_test.go` 与 handler 测试：归属/冲突/发布语义。
- `apps/console-web/src/app-branding-editor.test.ts`：白名单、dirty、空串与文案合并。
