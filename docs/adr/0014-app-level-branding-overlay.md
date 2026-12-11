---
status: accepted
date: 2026-12-10
decision_source: architecture-review-2026-12-09
---

# 应用级品牌覆盖：字段级回落，不动授权事实

多应用共用租户登录页时，租户品牌无法满足每个应用的呈现需求。朴素做法是复制一份完整品牌配置给应用，但这会让租户事实与策略入口出现多个权威源，且每次租户改文案都要同步所有应用。本决策采用**稀疏覆盖 + 字段级回落**：应用只保存允许变化的外观字段，其余一律跟随租户。实现契约见 [APP-BRANDING-CONTRACT.md](../contracts/APP-BRANDING-CONTRACT.md)。

- **数据模型**：新建 `app_brandings`，以 `(tenant_id, app_id)` 唯一，分别保存草稿 `draft_json`/`draft_version` 与已发布 `config_json`/`version`/`published_at`。草稿可编辑但不公开，发布才改变公开读取结果；发布 `{}` 是撤销覆盖的合法语义。
- **白名单是唯一入口**：应用只能覆盖 `productName`、`logoUrl`、`faviconUrl`、`primaryColor` 与 `login.copy[locale].headline/desc`。`tenantId`、`organizationName`、`copyright`、`locale` 属租户事实；`login.showRegister` / `showForgotPassword` 属登录策略入口；写方向出现即 `400`，读方向永不取应用值。
- **合并规则唯一 owner**：`brandresolve.Resolver` 是唯一实现字段级回落的代码点。公开端点、管理端预览、控制台编辑预览都调用它。空覆盖时结果与租户品牌深比较相等；已发布 JSON 损坏时返回错误而不是当作“没配”。
- **`client_id` 只是查询键**：公开端点保持 `GET /api/v1/public/tenants/:tenant/branding` 的路径与响应形状，新增可选 `client_id`。只有同租户 `status = active` 且存在已发布覆盖的应用才会改变外观；未知/停用应用照常返回租户品牌，身份的权威拒绝仍在 `/oauth2/authorize`。品牌内容只来自数据库，不采信 URL 中的任何外观字段。
- **资产 URL 收紧**：`logoUrl` / `faviconUrl` 只接受同源路径或合规 HTTPS 公网主机 URL，禁 IP、端口、userinfo、本机/元数据地址与 `data:`；复用 `domainverify.ValidDomain`。命中应用已验证域名时控制台显示标记，但 v1 不强制图片域名必须验证。
- **不改授权**：草稿与发布只记录 `app_branding.draft_saved` / `app_branding.publish` 审计事实，**不递增 `tenants.policy_version`**、不触发 `branding.changed`、不通知 CDN。外观变化不是授权状态变化，不能进入策略版本链。
- **租户隔离与管理边界**：仓储统一走 `db.BindTenant` / `db.QueryTenant`；未知或跨租户 app id 一律 `404`，不泄漏存在性。三条管理路由使用既有 `app:read` / `app:update` 权限码与 `console:admin` 通配，不新增 seed 权限。

代价是应用管理员只能调外观，不能改组织名或登录入口；这是刻意的边界——组织归属和认证策略必须由租户统一控制。发布与草稿分离则增加了写路径状态，但换来“编辑中不影响登录页、发布空对象即撤销”的可预测行为。
