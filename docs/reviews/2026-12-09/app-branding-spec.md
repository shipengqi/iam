# 应用级（第三方应用）登录页品牌实施规格书

> 日期：2026-12-09
> 定位：**可直接执行的实施规格**。设计决策已在会话中定案，本文只给落点、语义、验收与顺序。
> 项目约定：开发阶段不兼容旧数据、不留兼容壳；deep module（小接口 + 深实现）；租户隔离在存储层强制；面向用户的文案不暴露实现细节。

---

## 0. 实施前必读

### 0.1 已定案的设计决策（不再讨论）

| # | 决策 | 说明 |
|---|---|---|
| 1 | **租户品牌是默认基线** | 应用没有已发布品牌时，登录页与今天逐字节相同（零风险上线） |
| 2 | **应用品牌是稀疏 overlay，不是完整配置** | 应用只存它要覆盖的字段；租户改主色/标语时，未覆盖字段自动跟随 |
| 3 | **字段级回落，空 = 未设置** | 空串与缺省等价，一律回落租户；不支持"显式清空成空白" |
| 4 | **覆盖白名单** | 仅 `productName` / `logoUrl` / `faviconUrl` / `primaryColor` / `login.copy[locale].{headline,desc}` |
| 5 | **租户事实与策略入口不可覆盖** | `tenantId` / `organizationName` / `copyright` / `locale` / `login.showRegister` / `login.showForgotPassword` 永远取租户 |
| 6 | **解析只在服务端** | 公开端点返回合并后的完整 `tenantbranding.Config`；前端不做任何合并 |
| 7 | **配置权归租户管理员** | 复用 `app:read` / `app:update`；v1 不做应用自助配置（`client_id` 公开，自助配置等于开放钓鱼外壳） |
| 8 | **发布不递增 `policy_version`** | 品牌不改授权，与现有租户品牌链路一致；只走 `uow.Record` 审计 |
| 9 | **读不到可信状态一律 503** | 没有配置 → 回落；DB 故障/配置损坏 → 错误，绝不返回默认品牌冒充成功 |
| 10 | **未知或停用 client 视为"无 overlay"** | 公开端点不 404（避免客户端枚举、避免登录页渲染中断）；权威拒绝发生在 `/oauth2/authorize` 的 `invalid_client` |

### 0.2 不可动摇的现有约束

- **品牌 fail-closed**：`tenantbranding.Reader.Published` 读不到就返回 error，公开端点 503；不得新增"读不到就用默认"的吞错分支。
- **公开端点不泄漏草稿元数据**：响应不得出现 `draftVersion` / `publishedAt` / overlay 原始形态（现有 `public_router_test.go` 有断言）。
- **租户隔离**：`db.BindTenant` / `db.QueryTenant` 强制注入，调用方不得手写 `tenant_id` 条件。
- **单一登录渲染实现**：只有 `@iam/ui/branding-view`（`BrandingView` / `LoginFormView`）。禁止新增第二套登录 DOM 或第二套预览组件。
- **写意图与路由绑定**：`admincontract` 是 intent → route 的唯一 owner；新增写端点必须同时补 `routes.go`、`intents.go`、handler 派发、`make gen-contract`、`http-write-port.ts` 的 `ROUTE_EXECUTORS`，漏绑必须失败。
- **认证地址与品牌事实不得来自 URL**：`loginBase`/`authBase` 只来自部署配置；URL 只允许 `client_id` 作为**查询键**，品牌内容必须来自数据库。
- **不留兼容壳**：新 module 直接替换装配点，不加 deprecated 包装层。

### 0.3 迁移编号现状（重要）

当前最新迁移是 **`000038_captcha_axes`**（PG 37 个版本 / MySQL 38 个版本，MySQL 多 `000013`）。本方案新增：

| 用途 | 编号 | 文件名 |
|---|---|---|
| 应用品牌 overlay | **000039** | `000039_app_brandings` |

必须同步修改（否则 `make test-migrate` 红）：

- `packages/go/platform/migrate/declaration.go` → `Declared().Migrations` 追加 `{Version: 39, Name: "000039_app_brandings"}`（无 `Dialects`、无 `Recovery`）。
- `packages/go/platform/migrate/migrate_test.go` → 计数与 head 断言：Postgres `37 → 38`、MySQL `38 → 39`、head `000038 → 000039`、`exclude=19` 的 `37 → 38`。
- `migrations/postgres/000039_app_brandings.{up,down}.sql` 与 `migrations/mysql/000039_app_brandings.{up,down}.sql` 成对提供（`migcontract check` 要求声明与产物一一对应）。

---

## 1. 批次总览与依赖

| 批次 | 内容 | 依赖 | 上线效果 |
|---|---|---|---|
| **P1** | 迁移 + `appbranding` / `brandresolve` module + 公开端点加 `client_id` + sdk-js/pages-web 透传 | 无 | 行为等价（全部回落租户），链路已就绪 |
| **P2** | 管理端三个端点 + 控制台编辑/预览 | P1 的 overlay module | 租户管理员可配置应用品牌 |
| **P3** | Logo 域名校验收紧 + 契约/ADR/架构文档 | P2 | 治理与文档闭环 |

P1 可独立合并上线：没有任何应用配置 overlay 时，输出与现状完全一致。

---

## 2. 批次 P1：服务端解析 + 公开端点 + 前端透传

### 2.1 迁移 000039_app_brandings

`migrations/postgres/000039_app_brandings.up.sql`：

```sql
-- 应用级登录页品牌 overlay：只存应用要覆盖的字段，缺省字段回落租户已发布品牌。
-- 与 tenant_brandings 同构：config_json/version/published_at = 已发布，
-- draft_json/draft_version = 草稿（公开端点不可见）。
-- 不做 backfill：没有行的应用天然回落租户品牌。
CREATE TABLE IF NOT EXISTS app_brandings (
    id            VARCHAR(36) PRIMARY KEY,
    tenant_id     VARCHAR(36) NOT NULL,
    app_id        VARCHAR(36) NOT NULL,
    config_json   JSONB NOT NULL DEFAULT '{}'::jsonb,
    version       INT NOT NULL DEFAULT 1,
    published_at  TIMESTAMPTZ,
    draft_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
    draft_version INT NOT NULL DEFAULT 0,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_app_branding_app FOREIGN KEY (tenant_id, app_id) REFERENCES apps(tenant_id, id)
);

CREATE UNIQUE INDEX IF NOT EXISTS uk_app_branding ON app_brandings (tenant_id, app_id);
```

- `down.sql`：`DROP TABLE IF EXISTS app_brandings;`
- MySQL 版参照 `migrations/mysql/000036_app_permission_points.up.sql`：`JSON NOT NULL DEFAULT (JSON_OBJECT())`、`DATETIME(6)` + `ON UPDATE CURRENT_TIMESTAMP(6)`、`ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`；外键与唯一索引写法保持一致（MySQL 不支持 partial index，本表也不需要）。
- 外键依赖 `apps(tenant_id, id)`，该唯一约束由 `000036` 的 `uk_apps_tenant_id` 提供，**不要重复添加**。

### 2.2 Domain 实体

`packages/go/domain/entity.go` 新增（与 `TenantBranding` 同构，多 `AppID`）：

```go
type AppBranding struct {
    ID           string     `json:"id" gorm:"primaryKey;size:36"`
    TenantID     string     `json:"tenant_id" gorm:"size:36;uniqueIndex:uk_app_branding,priority:1"`
    AppID        string     `json:"app_id" gorm:"size:36;uniqueIndex:uk_app_branding,priority:2"`
    ConfigJSON   string     `json:"config_json" gorm:"type:jsonb"`
    Version      int        `json:"version" gorm:"default:1"`
    PublishedAt  *time.Time `json:"published_at"`
    DraftJSON    string     `json:"draft_json" gorm:"type:jsonb"`
    DraftVersion int        `json:"draft_version" gorm:"default:0"`
    CreatedAt    time.Time  `json:"created_at"`
    UpdatedAt    time.Time  `json:"updated_at"`
}
```

### 2.3 新 module `packages/go/platform/appbranding`（overlay 事实）

**Interface（只有两个操作）**

```go
// Overlay 是应用可覆盖字段的唯一声明；零值 = 全部回落租户。
type Overlay struct {
    ProductName string                       `json:"productName,omitempty"`
    LogoURL     string                       `json:"logoUrl,omitempty"`
    FaviconURL  string                       `json:"faviconUrl,omitempty"`
    PrimaryColor string                      `json:"primaryColor,omitempty"`
    Login       *LoginCopyOverlay            `json:"login,omitempty"`
}

type LoginCopyOverlay struct {
    // 只允许 copy；showRegister / showForgotPassword 属租户策略入口，禁止覆盖。
    Copy map[string]tenantbranding.LoginCopy `json:"copy,omitempty"`
}

// NormalizeOverlay 严格解码 + 白名单 + 规范化。
// 未知字段（含 organizationName/copyright/locale/tenantId/login.showRegister 等）→ error。
func NormalizeOverlay(raw string) (Overlay, string, error)

// Reader：应用是否已发布 overlay。
type Reader interface {
    Published(ctx context.Context, tenantID, appID string) (Overlay, bool, error)
}
```

**语义**

- `NormalizeOverlay`：`json.Decoder.DisallowUnknownFields()`；空串字段丢弃（保持"空 = 未设置"只有一种表示）；`primaryColor` 非法（非 `#RRGGBB`）→ 写方向报错（读方向由 `brandresolve` 回落）；`login.copy` 复用 `tenantbranding` 的语言标签与长度约束常量，不另立一套数字。
- `Published`：**没有行 / `published_at IS NULL` → `(Overlay{}, false, nil)`**；查询失败或已发布 JSON 损坏 → error（不得当作"没配"）。
- `GormReader` 用 `db.BindTenant` + `db.QueryTenant`，谓词 `published_at IS NOT NULL`；`StaticReader` 供测试注入。

### 2.4 新 module `packages/go/platform/brandresolve`（合并规则唯一 owner）

**Interface（一个方法）**

```go
type Resolver interface {
    // clientID 为空 → 纯租户品牌。
    Resolve(ctx context.Context, tenantID, clientID string) (tenantbranding.Config, error)
}

// AppSource 由装配方实现：按 (tenant, client_id) 取已发布 overlay。
type AppSource interface {
    PublishedByClientID(ctx context.Context, tenantID, clientID string) (appbranding.Overlay, bool, error)
}
```

**Implementation 规则（必须逐条有测试）**

1. `base, err := tenantReader.Published(ctx, tenantID)`；`err != nil` → 直接返回 error。
2. `clientID` 去空白后为空 → 返回 `base`。
3. `overlay, ok, err := appSource.PublishedByClientID(...)`；`err != nil` → 返回 error（公开端点 503）；`!ok` → 返回 `base`。
4. 合并（**只允许白名单字段**）：
   - `productName` / `logoUrl` / `faviconUrl`：overlay 非空则覆盖。
   - `primaryColor`：overlay 非空**且** `tenantbranding.ValidPrimaryColor` 为真才覆盖，否则回落 `base`。
   - `login.copy`：按 locale 逐条合并，overlay 的 `headline` / `desc` 各自非空才覆盖对应字段；overlay 未出现的 locale 保留 `base`；`base.login` 为 nil 时按 overlay 构造。
   - `login.showRegister` / `showForgotPassword`：**永远取 base**。
   - `tenantId` / `organizationName` / `copyright` / `locale`：**永远取 base**。
5. 返回的 `Config` 必须是完整可渲染形状（与今天公开端点输出同构），不携带 overlay 或版本元数据。

**关键不变量**：overlay 为空时 `Resolve` 结果与 `base` **深比较相等**（逐字节等价于现状）。

### 2.5 auth-service 装配与公开端点

- 新增 adapter `apps/auth-service/internal/handler/app_brand_source.go`：实现 `brandresolve.AppSource`，用 `db.QueryTenant` 关联 `apps`（按 `client_id` 定位 `id` + `status`）与 `app_brandings`（`published_at IS NOT NULL`）。**`status != active` 的应用视为无 overlay**（返回 `ok=false`，不报错）。查询失败 → error。
- `apps/auth-service/internal/authapp/build.go`（现约 197 行 `brandReader := tenantbranding.NewGormReader(store)`、308 行 `handler.NewPublicRouter(admission, brandReader, ...)`）：改为构造 `brandresolve` 实现并注入；依赖缺失仍按现有约定**构造期 panic**。
- `apps/auth-service/internal/handler/public_router.go`：
  - `PublicRouter.brands` 类型从 `tenantbranding.Reader` 换成 `brandresolve.Resolver`（`NewPublicRouter` 的 nil 校验保留）。
  - `branding` handler 读取 `client_id` query（`strings.TrimSpace`），调用 `Resolve(ctx, tenantID, clientID)`；错误仍返回 `response.CodeStateUnavailable` + `"branding state unavailable"`。
  - **路由路径与响应形状不变**：`GET /api/v1/public/tenants/:tenant/branding`（`client_id` 可选）。
  - `httpsurface.Route` 声明、`tenantadmission` 准入、限流策略不动。

### 2.6 sdk-js / pages-web

- `packages/sdk-js/src/client.ts`：`getBranding(clientID?: string)`，非空时追加 `?client_id=<encodeURIComponent>`；`Branding` 类型与导出不变。
- `apps/pages-web/src/App.tsx`：`client.getBranding(options.clientID)`（`options.clientID` 已由 `resolvePagesOptions` 从握手 query 取得）；`useEffect` 依赖补 `options.clientID`。`brandFailed` → `ErrorState kind="branding"` 行为不变。
- **不改** `BrandingView` / `LoginFormView` / `pages/Login.tsx` / `branding-view.css`。

### 2.7 验收（P1）

- `packages/go/platform/appbranding`、`brandresolve` 单测：空 overlay 等价、非白名单字段拒绝、非法颜色回落、copy 逐 locale 逐字段合并、flags/租户事实不被覆盖、tenant reader 报错上抛、app source 报错上抛、未知/停用 client 视为无 overlay。
- `auth-service` handler 测试：无 `client_id`（等价旧行为）、有 overlay、未知 client、停用 client、tenant 品牌读失败 503、app overlay 读失败 503、**公开响应不含 `draftVersion`/`publishedAt`/overlay 原始形态**。
- `make test`、`make test-migrate`、`go vet` 干净；`pnpm -r typecheck`、`pnpm -r test` 全绿（sdk-js / pages-web 新增用例覆盖 `client_id` 透传与缺省）。
- 真库 e2e（`scripts/e2e-config.sh` 扩展或新增脚本）：管理端未写任何应用品牌时，公开端点带/不带 `client_id` 输出相同。

---

## 3. 批次 P2：管理端 API + 控制台编辑与预览

### 3.1 Repository

`apps/admin-apiserver/internal/repository/app_branding_repository.go`（镜像 `branding_repository.go`）：

```go
type AppBrandingRepository interface {
    Get(ctx context.Context, tenantID, appID string) (*domain.AppBranding, error) // 无行返回带 tenant/app 的空行
    SaveDraft(ctx context.Context, tenantID, appID, config string) error           // ON CONFLICT (tenant_id, app_id)
    Publish(ctx context.Context, tenantID, appID, config string, version int, at time.Time) error // RowsAffected==0 → ErrNotFound
}
```

租户过滤由 `db.QueryTenant` 注入；`SaveDraft` 递增 `draft_version`，不动已发布列；`Publish` 只接受已存在行。

### 3.2 configwire（写方向）

`apps/admin-apiserver/internal/configwire/app_branding.go`：

```go
func DecodeAppBrandingDraft(raw []byte) (appbranding.Overlay, string, error)
```

- 字段白名单：`productName`(text 80) / `logoUrl` / `faviconUrl`(brandURL) / `primaryColor`(brandColor) / `login.copy`(copyMap，复用现有 `maxCopyLocales`/`maxHeadlineRune`/`maxDescRune`)。
- **出现任何非白名单键必须 400**，错误信息明确指出"应用品牌不能覆盖该字段"（例如 `organizationName`、`locale`、`login.showRegister`）。禁止静默丢弃。
- 复用 `branding.go` 的 `brandColor` / `brandURL` / `copyMap` validator，不复制第二套规则。

### 3.3 Service

`apps/admin-apiserver/internal/service/app_branding_service.go`（与 `BrandingService` 同构）：

- `Get(ctx, tenantID, appID) (*AppBrandingView, error)`：`AppBrandingView{ Overlay, DraftVersion, PublishedAt, Resolved tenantbranding.Config }`；`Resolved` 由 `brandresolve` 计算，供控制台预览。
- `SaveDraft`：校验 + `recorder.Record(ctx, "app_branding.draft_saved", []string{appID}, ...)` 与写入同事务。
- `Publish`：`draft_json` 为空（未编辑过）→ `409 CONFLICT "no branding draft to publish"`；**发布 `{}` 是合法的**，语义为"撤销应用品牌，回落租户"。
- **不递增 `tenants.policy_version`**；不接 `branding.changed` / CDN。
- **应用归属校验**：`appID` 必须属于当前租户且存在，否则 `404`（不暴露跨租户应用是否存在）。

### 3.4 路由、意图与派发

`packages/go/platform/admincontract/routes.go` 新增三条（紧邻现有 apps 路由）：

| routeID | 方法 | 路径 | scope | intent | 权限码 |
|---|---|---|---|---|---|
| `getAppBranding` | GET | `/api/v1/apps/:id/branding` | tenant | — | `app:read` |
| `saveAppBrandingDraft` | PUT | `/api/v1/apps/:id/branding` | tenant | `APP_BRANDING_SAVE` | `app:update` |
| `publishAppBranding` | POST | `/api/v1/apps/:id/branding/publish` | tenant | `APP_BRANDING_PUBLISH` | `app:update` |

- `intents.go` 追加两个 `live(...)`；**不新增 seed 权限条目**（`console:admin` 通配已覆盖）。
- `apps/admin-apiserver/internal/handler/app_branding.go` + `router.go` 派发 map 追加三项；`RouterDeps` 增加 `AppBrandingSvc`，缺失即构造期失败。
- `make gen-contract` 重新生成 `apps/console-web/src/admin-contract.generated.ts`。
- `apps/console-web/src/http-write-port.ts` 的 `ROUTE_EXECUTORS` 追加对应三项（漏绑会在类型/运行期失败，这是既有不变量）。

### 3.5 console-web

- `data.ts`：新增 `AppBrandingOverlay` / `AppBrandingView` wire 类型。
- `api.ts`：`loadAppBranding(id)` / `saveAppBrandingDraft(id, overlay)` / `publishAppBranding(id)`，全部走 `request` + `path("...")`，**不手写 URL**。
- 新深模块 `apps/console-web/src/app-branding-editor.ts`（纯 TS，可单测）：`normalize` / `update` / `validate` / `dirty` / `overlayOf` / `copyLocales` / `setCopy`；字段白名单与租户编辑器不同（**不含** `organizationName` / `copyright` / `locale` / `showRegister` / `showForgotPassword`）；空串保留在草稿里由后端归一化丢弃。
- 应用页新增品牌编辑入口 + 只读预览（`BrandingView preview`，注入 `Resolved`）；显示当前生效来源（应用品牌 / 租户默认）。
- 文案同步 `apps/console-web/src/i18n/messages.ts`（中英）：只写用户能做什么、会发生什么；**不得出现 overlay / 草稿 / 回落 / draft 等实现术语**。
- 写路径走既有 `write-actions.ts` + `http-write-port.ts`；保存失败保留草稿、不显示成功。

### 3.6 验收（P2）

- Go：非白名单字段 400；跨租户/未知 app 404；`Publish` 不递增 `policy_version`（真库断言）；发布 `{}` 后公开端点回落租户；草稿写入不影响公开端点；无草稿发布 409。
- `make gen-contract` 后 `git diff --check` 干净、`pnpm -r typecheck`、`pnpm -r test` 全绿；新增 `app-branding-editor` 单测（白名单、dirty、空串、copy 合并）。
- 浏览器 e2e 规格可先 `--list` 校验；本机依赖不全时不必强跑（沿用现有口径）。

---

## 4. 批次 P3：收紧与文档

- **Logo/Favicon 域名规则**：复用 `appdomain` / `domainverify` 的主机名判定（ASCII 小写公网主机名；禁 IP 直连、端口、userinfo、私网/回环/云元数据地址；禁 `data:`）。v1 至少做到 https + 上述禁止项；控制台在 host 命中 `app_verified_domains`（verified 且未 suspended）时显示"域名已验证"标记。是否强制"必须已验证域名"见 §6 待确认项。
- `docs/contracts/APP-BRANDING-CONTRACT.md`：公开端点（含 `client_id`）、管理端三端点、回落语义、错误语义、不覆盖字段清单。
- `docs/adr/0014-app-level-branding-overlay.md`：记录 overlay + 字段级回落 + 租户管理员所有 + 不覆盖租户事实/策略入口 + 不递增 `policy_version`。
- `docs/ARCHITECTURE.md` 增一节记录现状与边界。

---

## 5. 全局验收清单

1. `make test`、`go vet`、`make test-migrate`、`make check-deploy-contract` 全绿。
2. `pnpm -r typecheck`、`pnpm -r test` 全绿；`make gen-contract` 后无手写漂移。
3. 无应用品牌时，带/不带 `client_id` 的公开端点输出**逐字节相同**。
4. 应用 overlay 存在时，仅白名单字段变化；`organizationName` / `copyright` / `locale` / `tenantId` / `login.showRegister` / `login.showForgotPassword` 恒等于租户值。
5. 公开端点永不返回草稿内容与版本元数据；DB 故障一律 503，不返回默认品牌。
6. 未知 / 停用 `client_id` 不 404，登录页正常渲染，权威拒绝仍在 `/oauth2/authorize`。
7. 发布应用品牌不递增 `tenants.policy_version`，不触发策略快照失效。
8. 登录页只有一份渲染实现（`@iam/ui/branding-view`），控制台预览复用同一组件。
9. `client_id` 只作为查询键；URL 中任何品牌内容都不被采信。

---

## 6. 待确认项（实施前请拍板，默认按"建议"执行）

| # | 问题 | 建议 |
|---|---|---|
| 1 | 应用 `logoUrl` 是否必须落在该应用已验证域名下 | v1 宽松（https + 禁私网/回环/元数据）并标注"已验证"；稳定后收紧为强制 |
| 2 | 应用是否可覆盖 `productName` | 允许（这是应用品牌最核心的诉求）；`organizationName` 仍禁止，避免误导"用户属于哪个组织" |
| 3 | 是否给应用自助配置留口子 | v1 不做；若将来要做，必须先有委托授权模型 + 审核/撤销路径，不能直接开放 `client_id` 自助 |

---

## 7. 实施时容易踩的坑

- **不要在 pages-web / console-web 里合并 overlay**：解析唯一真相源是 `brandresolve`；前端合并会让两条路径结论分叉。
- **不要给公开端点加新路径或新字段**：保持 `tenantbranding.Config` 形状，否则前端会开始二次合并。
- **不要把 overlay 存成完整 config**：那样租户改色应用不跟随，也失去"发布 `{}` 即撤销"的能力。
- **未知 client 不要 404**：会把公开端点变成客户端枚举接口，并让登录页直接进入错误态。
- **不要让应用覆盖 `organizationName` / `copyright` / `locale` / 登录链接显隐**：前三个是租户事实，后两个对应租户认证策略入口。
- **发布不得递增 `policy_version`**、不得接 `branding.changed`/CDN：品牌不改授权。
- **迁移必须同步 `declaration.go` 与 `migrate_test.go` 计数**，否则 `make test-migrate` 立刻红。
- **新增管理端路由必须四件套齐全**：`routes.go` + `intents.go` + handler 派发 + `ROUTE_EXECUTORS`（外加 `make gen-contract`）。
- **MySQL 写法差异**：无 partial index、`JSON` 默认值用 `JSON_OBJECT()`、时间列用 `DATETIME(6)`；参照 `000036` / `000037`。
- **租户过滤不要手写**：`db.BindTenant` / `db.QueryTenant` 是唯一入口。
- **不要新增第二套预览 DOM**：控制台预览只用 `BrandingView preview`。
- **文案不要暴露实现术语**：`overlay` / `草稿` / `回落` / `draft` 等词不进 UI。

---

## 附录 A：wire 示例

应用 overlay（`app_brandings.config_json`，稀疏）：

```json
{
  "productName": "Acme CRM",
  "logoUrl": "https://cdn.acme.com/logo.png",
  "primaryColor": "#0A84FF",
  "login": { "copy": { "zh-CN": { "headline": "登录 Acme CRM", "desc": "使用企业账号继续" } } }
}
```

公开端点响应（合并后，形状不变）：

```json
{
  "tenantId": "t-acme",
  "productName": "Acme CRM",
  "organizationName": "Acme 集团",
  "copyright": "© 2026 Acme",
  "primaryColor": "#0A84FF",
  "logoUrl": "https://cdn.acme.com/logo.png",
  "locale": ["zh-CN", "en"],
  "login": { "showRegister": true, "showForgotPassword": true,
             "copy": { "zh-CN": { "headline": "登录 Acme CRM", "desc": "使用企业账号继续" } } }
}
```

## 附录 B：字段归属速查

| 字段 | 归属 | 应用可否覆盖 |
|---|---|---|
| `tenantId` | 租户事实 | 否 |
| `organizationName` | 租户事实 | 否 |
| `copyright` | 租户事实 | 否 |
| `locale` | 租户事实（语言集合/主语言） | 否 |
| `login.showRegister` / `showForgotPassword` | 租户策略入口 | 否 |
| `productName` | 外观 | 是 |
| `logoUrl` / `faviconUrl` | 外观 | 是（受 URL 规则约束） |
| `primaryColor` | 外观 | 是（须 `#RRGGBB`） |
| `login.copy[locale].headline` / `desc` | 外观 | 是（逐字段、逐 locale） |

## 附录 C：涉及文件清单

- 迁移：`migrations/postgres/000039_app_brandings.{up,down}.sql`、`migrations/mysql/000039_app_brandings.{up,down}.sql`、`packages/go/platform/migrate/declaration.go`、`packages/go/platform/migrate/migrate_test.go`
- 领域/平台：`packages/go/domain/entity.go`、`packages/go/platform/appbranding/*`（新）、`packages/go/platform/brandresolve/*`（新）
- auth-service：`internal/handler/app_brand_source.go`（新）、`internal/handler/public_router.go`、`internal/authapp/build.go`
- admin-apiserver：`internal/repository/app_branding_repository.go`（新）、`internal/configwire/app_branding.go`（新）、`internal/service/app_branding_service.go`（新）、`internal/handler/app_branding.go`（新）、`internal/handler/router.go`
- 契约：`packages/go/platform/admincontract/routes.go`、`intents.go`（+ `make gen-contract`）
- 前端：`packages/sdk-js/src/client.ts`、`apps/pages-web/src/App.tsx`、`apps/console-web/src/{data.ts,api.ts,app-branding-editor.ts,http-write-port.ts,i18n/messages.ts}`、应用页组件
- 文档：`docs/contracts/APP-BRANDING-CONTRACT.md`、`docs/adr/0014-app-level-branding-overlay.md`、`docs/ARCHITECTURE.md`
