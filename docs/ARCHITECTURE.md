# IAM 平台架构设计（通用用户管理 / 权限管理系统）

> 版本 v0.4 · 2026-12-11 · 目标：一套 IAM 服务多个系统产品，支持 SaaS 与私有化部署
>
> 本文是**设计真相源**：说明系统应该是什么样、为什么这样分工。当前实现状态见 §15，未完成项见 [TODO.md](TODO.md)，已验收接口见 [contracts/](contracts/README.md)，远端环境与命令见 [remote-dev-env.md](runbooks/remote-dev-env.md)。
>
> 约定：【已实施】= 代码与契约已落地；【远期】= 尚未纳入基础链路；具体行为始终以代码和测试为准。A1～G 批次于 2026-12-01 验收；公网域名/CA、K8s、gRPC mTLS、真实 Kafka broker、MySQL 业务 profile 与真实外部提供方仍待部署验收。历史轮次的完整过程记录已清理，需要追溯时查 git 历史。

---

## 0. 已确认决策

| 议题 | 定稿结论 |
|---|---|
| 定位 | 一家公司内部多个产品共用一套 IAM，避免重复实现；同时支持 SaaS 与私有化部署 |
| 前端 | React + TypeScript 7 + Vite；UI 组件自研，不引入 shadcn 等组件库 |
| 通用页面 | 托管页面（Hosted UI），固定响应式布局，仅做**品牌白标**：产品名、组织名、主题色、背景、Logo、copyright |
| 管理页面 | 独立应用，不可定制；本身作为 OIDC 客户端复用托管登录页（自举） |
| 协议 | M1 只做 OIDC/OAuth2 + 账密；协议适配器接口预留 SAML/CAS/LDAP/社交 IdP |
| 身份模型 | tenant → org（树形组织）→ user；手机号 + 邮箱双主标识 |
| RBAC | Casbin，domain 需支持**组织维度**与组织树权限继承 |
| SSO | 平台核心特性：跨应用单点登录 + 静默认证 + 单点登出 |
| 通知 | 手机号/邮箱双通道；阿里云短信/邮件优先，Provider 接口可插拔 |
| 部署 | SaaS 共享实例 + 私有化单/少租户实例，同一套代码配置驱动 |
| 数据 | MySQL / PostgreSQL / Redis / RabbitMQ·Kafka·Redis 队列，全部接口抽象 |
| 工具 | JS/React/Go SDK + `iamctl` CLI |
| 合规 | 按推荐基线（见 §12） |
| 存储分层 | Session/SSO/验证码/限流 → Redis（权威）；Casbin 策略/租户配置/品牌/JWKS → 进程内存（DB 持久化 + MQ 失效 + 版本对账）；auth-service 保持无状态 |
| 会话策略 | 租户默认策略 + **用户可自行配置**（在租户允许的范围内），支持设备指纹（分步实现） |
| 验证码 | M1 自建图形验证码，Provider 化预留阿里云；不首期接阿里云 |
| 密码安全 | 密码泄露检测 + 多次错误锁定策略（可配）；私有化可关外网检测 |

---

## 1. 部署形态：一套代码，两种模式

核心场景是**一家公司多个产品共用 IAM**，因此默认所有产品共享同一个用户池（不做应用级用户隔离），SSO 是首要价值。

| 维度 | SaaS 模式 | 私有化模式 |
|---|---|---|
| 租户 | 多租户共享实例 | 单租户（或少量租户） |
| 数据库 | 共享库 + `tenant_id` 隔离 | 独立库；可启用 PG RLS 加固 |
| 域名 | `auth.example.com` + 租户自定义域 | `auth.corp.com`（Cookie domain 设为 `.corp.com`） |
| 升级 | 平台统一升级 | 客户自管，提供 Helm Chart / docker-compose 离线包 |
| 配置 | `DEPLOY_MODE=saas` | `DEPLOY_MODE=private` |

配置差异收敛到 `configs/` 下的 profile，业务代码不感知部署模式。私有化模式仍需外网访问阿里云短信/邮件；Provider 接口允许替换为本地 SMTP/其他云。

---

## 2. 总体架构

```
                   ┌───────────────────────────────────────┐
                   │   公司内多个产品应用（共享用户池 + SSO） │
                   │   Web A / Web B / Mobile / 内部系统     │
                   └────┬───────────────────────┬───────────┘
       OIDC 重定向/静默   │                       │ SDK 本地 JWKS 验签
                        ▼                       │
┌─────────────────────────────────────────────────────────────────────┐
│  认证域 auth.<domain>                                                │
│  ┌────────────────────────┐     ┌────────────────────────────────┐  │
│  │ pages-web              │◄───►│ auth-service                   │  │
│  │ 固定响应式布局           │品牌 │ OIDC Provider (M1)             │  │
│  │ Login/Register/改密/    │配置 │ SSO Session / Token / 策略       │  │
│  │ MFA/Consent/Logout     │     │ ProtocolAdapter 扩展点           │  │
│  └────────────────────────┘     └──────┬────────────┬────────────┘  │
└─────────────────────────────────────────┼────────────┼──────────────┘
                                          │            │
              ┌───────────────────────────┼────────────┼─────────────┐
              │                           ▼            ▼             │
              │  ┌──────────────────┐  ┌──────────┐  ┌────────────┐  │
              │  │ console-web      │  │  Redis   │  │    MQ      │  │
              │  │ 管理台(不定制)    │  │SSO Session│  │audit/notify│  │
              │  └────────┬─────────┘  │JWKS/限流 │  └─────┬──────┘  │
              │           │ REST       └──────────┘        │         │
              │           ▼                                ▼         │
              │  ┌──────────────────┐        ┌──────────────────────┐ │
              │  │ admin-apiserver  │───────►│ worker               │ │
              │  │租户/组织/用户/角色 │  事件   │审计落库/通知/Webhook   │ │
              │  │应用/品牌/审计      │        └──────────────────────┘ │
              │  └────────┬─────────┘                                 │
              └───────────┼───────────────────────────────────────────┘
                          ▼
          ┌────────────────────────────────────────┐
          │ PostgreSQL 16 / MySQL 8                │
          │ tenants/orgs/users/roles/apps/brandings │
          └────────────────────────────────────────┘
```

**三域名隔离**：`auth.<domain>`（认证流量）、`console.<domain>`（管理台）、`api.<domain>`（管理 API）。认证热点与管理流量物理分离。

---

## 3. 服务边界

| 服务 | 职责 | 扩展 |
|---|---|---|
| `auth-service` | OIDC 端点、登录注册、SSO Session、Token 签发、验证码/密码校验、**认证与资源鉴权（Authorize）**、策略执行 | 无持久状态（策略快照可重建），HPA 按 QPS 扩；所有 app 的鉴权入口 |
| `admin-apiserver` | 租户/组织/用户/角色/应用/品牌/审计 CRUD；同事务记录审计与策略失效 outbox，由 worker relay 发布 | 低频，少量副本；**不做资源鉴权判定**，经 gRPC 委托 auth-service |
| `worker` | 审计落库、短信邮件、Webhook、缓存失效广播 | 按队列长度扩 |

不拆独立 user-service：用户域被 auth 与 admin 共用，拆开引入跨服务事务。采用 monorepo 共享 `packages/go/domain`，运行时隔离。

`auth-service` 内部目录：

```
internal/
├── handler/       # HTTP 层：认证端点 + OIDC Provider + 联邦回调 + introspect
├── oauthauthorization/ # PAR、认证保证复核、同意暂停/续接、scope 收窄与授权码交付
├── sessionlogout/ # 本地撤销与 Back-Channel 通知协调，HTTP 与联邦入口共享
├── oidc/          # OIDC 核心：授权码 / PKCE / Refresh / JWKS / TokenClaims
├── federation/    # 外部 IdP 联邦（含社交登录 Provider）
├── usecase/       # login, register, sso, token, mfa, logout
├── authcompletion/# 统一认证完成、待完成挑战生命周期、登录审计与凭据交付
├── policysnapshot/# 策略快照 + MQ 失效 + 版本对账（集中鉴权）
├── selfservice/   # 会话认证器生命周期：TOTP/Passkey、用户限流、因子策略、事务审计与轮换
├── authz/         # 传输无关的令牌授权与内省：受众、DPoP、租户、scope、Platform Grant、RBAC
├── grpcserver/    # 权威 gRPC 适配：ValidateToken / Authorize / GetSession 等
├── tenantadmission/ # 租户地域准入 + 配置缓存 + fail-closed
├── lockout/ captcha/ mfa/ sso/ sessionissue/ ...
└── domain/        # 复用 packages/go/domain 共享领域库
```

> 目录现状（2026-11-29 审查对齐）：最初设计中的 `protocol/` 目录实际落地为
> `oidc/` + `federation/`（分协议/分联邦实现），功能已覆盖且更清晰；不强行
> 重命名代码，仅在此记录命名差异。

---

## 4. 通用页面：品牌白标 + 固定响应式布局

**不做字段/布局 Schema 编排**（已确认布局不可定制），页面结构固定，通过 CSS 变量注入品牌配置，天然响应式（移动端/桌面端）。

### 4.1 品牌配置模型

```json
{
  "tenantId": "t_01J...",
  "productName": "XX 管理平台",
  "organizationName": "XX 科技",
  "logoUrl": "https://cdn.example.com/logo.svg",
  "faviconUrl": "...",
  "copyright": "© 2026 XX 科技 版权所有",
  "primaryColor": "#4F46E5",
  "background": { "type": "image", "url": "...", "overlay": 0.3 },
  "locale": ["zh-CN", "en-US"],
  "login": {
    "showRegister": true,
    "showForgotPassword": true,
    "copy": {
      "zh-CN": { "headline": "欢迎回到\n你的工作空间", "desc": "一次登录，进入全部已授权应用。" },
      "en-US": { "headline": "Welcome back\nto your workspace" }
    }
  }
}
```

存 `tenant_brandings(tenant_id, config_json, version, published_at)`；公开只读接口 `/api/v1/public/tenants/{tenant}/branding`，CDN 按 `tenant+version` 缓存；管理台提供表单 + 实时预览，草稿/发布分离。

`login.copy` 按 locale 分组配置登录页标语，`\n` 表示换行；未命中的语言或留空的字段回落 `@iam/ui` 的内置文案，租户因此可以只覆盖其中一段。写入侧只接受 BCP 47 形状的语言键（headline ≤ 60、desc ≤ 120、≤ 10 种语言），归一化时丢弃空语言键、空字段与空表，让「未配置」在 wire 上只有一种表示。

`locale` 是**有序的支持语言列表，首项为主语言**：它决定首次访问（URL 与本地存储都未指定语言时）的登录页语言，也是系统邮件在用户未设偏好语言时的兜底语言。登录页切换器只在声明了多种语言时出现，且只在声明集合内轮转；未声明视为不限制。管理台把「支持语言」多选与「默认语言」单选投影成这个数组，写入侧校验 BCP 47 形状并拒绝重复项，归一化时 trim / 去空 / 去重保序。平台支持的语言固定在 `packages/ui/src/locales.ts`，新增语言必须同时补对应字典。

### 4.2 渲染机制

- `pages-web` 启动时/切换租户时拉取品牌配置 → 写入 CSS 变量（`--brand-primary` 等）→ `@iam/ui` 视图在 `.iam-view` / `.iam-theme-root` 作用域内消费（不写 `:root`，与管理台 token 隔离）。
- 布局固定但响应式：`grid` + 断点（`sm/md/lg`），移动端单列、桌面端左右分栏。
- 页面类型：`login` `register` `forgot-password` `reset-password` `mfa` `consent` `logout` `error`。
- 浏览器授权、联邦登录/回调、SAML ACS 与登出导航的本地错误，由公共 HTTP surface 安全跳转至部署配置 `PAGES_BASE_URL` 下的 `/error`，主错误页在 `pages-web` 复用品牌、主题与多语言；只传受控错误分类和租户，不传原始描述、凭据或请求回跳 URL。错误页不以安全策略加载成功为渲染前提，也不自动刷新/重放一次性回调，提示返回应用重新发起。未配置合法托管地址时 Go 仅提供最小自包含 HTML 兜底。已校验的 RP 回调保留协议错误与原 state；JSON 调用方及显式 `format=json` 保留原格式/状态，Token/PAR 等普通 API 不参与 HTML 协商。
- `copyright` 固定渲染在页面底部，文案由租户配置，支持多语言；布局位置不可定制。
- 前端采用系统字体与语义化浅/深色 token：管理台为侧栏、工具栏与实色内容面板；窄屏导航可横向滚动，列表状态与操作不因宽度隐藏。托管页保留品牌渐变背景、装饰圆环与表单侧柔光，品牌介绍与认证表单双栏在窄容器转单栏；表单使用实色卡片，自定义深色品牌背景按需增加可读性蒙层，默认浅色渐变不改变。托管页与管理台品牌预览共用 `@iam/ui` 样式；键盘焦点、减少动态效果、增强对比度与安全区均由视图层支持。入场、反馈与局部动效只作用于透明度和合成层变换，不延迟表单可用性；品牌区动效只聚焦左上角 Logo/产品名（从上方落下并做三次衰减回弹、悬停图标回弹与字素波浪）和主标题（按显式换行逐行遮罩过冲、悬停逐行轻抬，DOM 文本保留原换行并提供完整 aria-label），语言或异步文案更新走短过渡而不重播 Logo。管理台预览与系统减少动态效果下不执行这些 WAAPI 动画，运行中开启减少动态效果会取消在途动画并恢复静态。
- 新增字段（如企业统一社会信用代码）走**平台版本升级**，不由租户配置——避免把简单定制变成配置系统负担。

### 4.3 管理台自举

`console-web` 是平台注册的 OIDC 客户端，登录跳转到托管页面。品牌配置的每次改动对管理台和所有产品同时生效，无重复实现。

控制台的登录、回调和 RP-Initiated Logout 复用 `@iam/sdk-js`，通用托管页面链接同样由 SDK 校验与拼装，只携带租户和可选的一次性 token。控制台只适配部署配置、标签页存储与导航；登录校验和管理请求共用一个 `IAMClient` 与 `TokenSession`，刷新单飞、同次请求 ID 与 401 重试在 SDK 内统一。会话过期跳转共用一次握手，网络/服务故障与刷新冲突保留凭据供重试；认证错误保留 SDK 的 `IAMError`，在渲染期按 code/details 映射安全文案。

控制台的数据生命周期按两种接口划分：`console-read` 统一管理全局快照、服务端分页列表和选中对象的子资源读取；订阅决定生命周期，查询或对象变化取消旧结果，写意图按声明的集合自动刷新所有命中的读取。加载租约归属于该控制台实例，并从读取快照供页面消费；角色治理、用户成员关系、组织搜索和 Webhook 投递记录共用这套机制。

控制台写模块按意图声明请求、失效集合和待处理目标，直接使用 HTTP 传输；在途计数归属于控制台实例，按意图与目标订阅，重叠请求全部结束后才解除待处理状态。

`draft-collection` 只管理单对象的服务端基准、类型化编辑、校验、保存与发布，适用于租户安全策略、租户品牌、应用品牌覆盖和组织 MFA 策略。写成功直接应用服务端回传的基准；保存期间的新编辑保留为未保存草稿，换对象或取消后的迟到响应不覆盖当前对象。租户策略的 wire 投影与回传保持纯函数，租户和应用品牌共用基础字段校验；租户品牌的首读与全局快照共享，完整写响应同时更新全局品牌，无需追加 GET。服务端仍拥有配置校验和应用品牌字段回落的权威规则。


---

## 5. SSO：平台核心特性

用户在同一浏览器登录产品 A 后，访问产品 B 无需再次输入凭据。

### 5.1 机制

1. **中央 SSO Session**：认证 host 下的 HttpOnly、host-only Cookie，服务端登录关联存 Redis；按身份域区分。产品通过授权跳转复用中央认证，不共享认证 Cookie 给各产品子域。
2. **静默认证**：产品 B 发起 `/authorize?prompt=none`，auth-service 检查 SSO 的真实认证上下文是否仍有效且满足当前策略，再签发 code；无会话或需补充认证时返回相应需要交互结果，SDK 引导正常认证。
3. **授权确认（可选）**：租户级开关 `consent_required`，首次跨应用登录或新增 scope 时展示 consent 页。2026-12-05 落地（R-06/R-10）：`oauth_grants` 记录完整授权范围；`/authorize` 用一次性事务跳托管同意页；用户自助端点 `/api/v1/me/grants` 可查看与撤销；撤销经 `credentialgate.GrantChecker` 在验签/刷新时即时生效。
4. **单点登出**：OIDC RP-Initiated Logout（前端登出）+ Back-Channel Logout（通知各应用清除本地会话）。
5. **会话管理**：管理台可查看活动会话、强制下线；用户自助登出其他设备。

### 5.1.1 持久凭据代际（2026-11-30 已确认）

账号权威数据库记录维护独立 credential_version，原认证及其 SSO、授权码、Access/Refresh Token 关联同一代际。改密、全局下线等全局认证作废操作递增代际；后续验证与签发检查当前代际，不能因 Redis 撤销标记过期使旧认证重新有效。

授权码兑换、Refresh 轮换沿用原认证代际，不读取新版本为旧认证签发。密码等认证证据必须对应所验证的代际，凭据变更与代际同事务提交，并检查并发改密/签发。身份所属域决定权威账号版本，平台操作者不读取目标业务租户的版本。

凭据代际与资料乐观锁、角色/组织授权版本分别管理；组织权限变化和姓名头像修改不全局作废登录。状态无法确认时返回 503。会话列表过滤旧代际会话时，同一请求只读取一次权威账号状态再比较各会话代际；账号停用或不存在视为无有效会话，存储故障与跨租户绑定错误仍 fail-closed 返回错误。局部退出、刷新恢复、统一上下文及 MFA 规则见 §5.1.2～§5.1.5，决策见 [ADR-0005](adr/0005-persistent-credential-generation.md)，接口事实见 [C2](contracts/C2-AUTH-CONTRACT.md) 与 [C3](contracts/C3-REVOCATION-REFRESH-CONTRACT.md)。

### 5.1.2 明确撤销范围（2026-11-30 已确认）

默认退出当前浏览器的登录会话及关联应用凭据，其他设备独立登录保留；退出所有设备或管理员全局下线递增账号凭据代际。Refresh 重放按规则作废相应轮换链及关联访问凭据，单 Token 撤销只作用于明确且获准目标。

会话和 family 使用独立标识及权威有效状态，UserID、client_id、IP 或 User-Agent 不作为范围合并依据。缺失可信当前会话不退化为全局下线，账号、会话、family 和 Token 目标在作废接口中明确表达。SSO Cookie 自然到期与主动退出分别处理，关联作废状态必须覆盖凭据剩余寿命。

决策见 [ADR-0006](adr/0006-explicit-revocation-scopes.md)，接口事实见 [C3 契约](contracts/C3-REVOCATION-REFRESH-CONTRACT.md)。普通退出、重放与单 Token 撤销按声明的目标作用域执行，不再隐式扩大为用户级作废。

### 5.1.3 刷新提交与结果回取（2026-11-30 已确认）

使用稳定请求 ID 关联同次刷新，结果回取窗口初始设为 30 秒。确认未提交的可重试故障不消费旧 Token；已提交但响应丢失，原请求可取回同一组凭据，不再次轮换或延长生命周期。不同请求在短暂并发窗口返回冲突，不终止 family；已知结果过期或后继已被消费，明确要求恢复当前状态或重新认证。

回取重检原认证代际、会话和 family 有效性，已撤销凭据不因结果缓存重新交付。先准备再条件提交旧状态、新 Refresh 及结果，提交确认后响应；未知提交结果通过同次记录恢复。请求 ID 是可选协议扩展，普通 OAuth 客户端正常轮换兼容，SDK 同次重试保留 ID 并协调共享状态。

决策见 [ADR-0007](adr/0007-refresh-commit-and-result-recovery.md)，接口事实见 [C3 契约](contracts/C3-REVOCATION-REFRESH-CONTRACT.md)。统一认证、MFA 和联邦默认规则见 §5.1.4～§5.1.6。

### 5.1.4 统一认证上下文（2026-11-30 已确认）

密码、因子、Passkey 和外部 IdP 入口产生可信认证上下文，统一记录主体、身份所属域、实际方法与时间、已验证因子、凭据代际和事务关联。账号因子可用性、本次验证结果及当前策略要求分别管理，完整签发消费已经完成且仍有效的认证结果。

SSO 复用和有保证要求的资源访问对照当前策略，旧密码保证不因后来启用 MFA 或签名仍有效而自动满足要求；Refresh 和 SSO 续期保持原认证时间及保证。实际补充/重新认证才产生新证据，非 SSO 登录仍可完成本次授权，外部保证只接受已验证且明确信任的映射。

决策见 [ADR-0008](adr/0008-unified-authentication-context.md)。上下文、完成判定、MFA 组合/生命周期及联邦关联见 §5.1.5～§5.1.6；签发与页面衔接已落地，接口见 [C2 契约](contracts/C2-AUTH-CONTRACT.md)。

OAuth2 授权由 `oauthauthorization` 模块统一经营 PAR、SSO 读取与续期、认证保证、同意暂停/续接、权限 scope 收窄和授权码签发。模块只接收授权参数、身份域和会话口令，返回跳转目标或结构化错误；HTTP adapter 负责解析请求与选择 302/JSON 响应。同意事务保存原始 step-up 要求及认证来源，续接在写入 grant 前重新对照当前账号、凭据代际、因子与策略，并复核原始认证新鲜度。账号条款、GDPR、grants 与设备管理由独立账号 HTTP adapter 持有；本地撤销成功后的 Back-Channel 通知通过共享 `sessionlogout` 模块协调。

### 5.1.5 MFA 组合与恢复（2026-11-30 已确定）

正常 MFA 支持密码+TOTP、密码+有效安全密钥断言，以及本次完成 UV 的独立 Passkey；仅注册认证器不证明本次完成。强制首登在受限绑定内确认认证器，密码+一次性恢复码进入受限恢复，重新绑定后才取得完整凭据。

恢复码保留至少 128 位随机强度，有效至使用、重新生成或相应认证器作废，校验值持久保存；TOTP 密钥加密持久保存，成功时间步原子防重用，同次事务恢复不重复消费。平台域默认强制 MFA，业务域和用户设置不能降低身份域最低要求。

详见 [ADR-0009](adr/0009-mfa-authenticator-and-recovery-lifecycle.md)。恢复码、TOTP 防重用与验证故障语义已落地，见 [C2 契约](contracts/C2-AUTH-CONTRACT.md) 与 §16.3.1。

会话认证器生命周期由 `selfservice.Module` 持有：TOTP 注册、确认与 step-up，以及 Passkey 注册的因子策略检查均在模块内执行。高敏自助操作共用 `ScopeMFAStepUp` 的 `tenantID:userID` 预算，限流器缺失、未知 scope 或状态不可确认均拒绝；明确禁用的已知策略可放行。TOTP pending 写入与确认分别记录 `account.mfa_enrolled` / `account.mfa_confirmed`，认证器变更和审计通过同一 `uow` 提交，确认提交后按新代际轮换会话。`domain/recentauth` 提供共享近期认证判断，使用 C2 的 15 分钟认证器窗口和 C4 的 5 分钟联邦绑定窗口；调用方另行复核权威账号与凭据代际。受限首登/恢复仍由认证完成事务交付，不套用会话窗口。

`authcompletion.Module` 在构造期绑定登录审计器和 `sessionissue.Issuer`，统一持有密码、联邦与 Passkey 的登录交付，以及 TOTP/恢复码/Passkey 待完成事务的生命周期。终结动作按“租户准入 → 预读目的与归属 → 原子消费并复核归属 → 原证据代际检查 → 因子验证 → 当前策略判定 → 固化已验证事实 → 登录审计 → 交付 → 清除事务”执行。错误重签保留原认证事实、授权绑定与尝试预算，并复制错误信封；审计或交付失败后的同次重试跳过因子验证，同时复核记录中的代际，已确认绑定也不能借后来的账号代际复活。非终结绑定只预读事务，不消费。

### 5.1.6 外部身份绑定（按用户授权已选定）

默认关闭按邮箱自动合并和 JIT。绑定使用稳定身份源命名空间及 subject，自助关联需当前账号及外部身份双向确认，管理预置需相应身份映射权限。JIT 明确启用时，新账号不自动加入组织或取得角色，停用/删除身份不因首次关联恢复。

发行者或目录替换不能复用旧主体，邮箱验证状态独立管理，解绑保留可用登录方式。平台身份源由平台权限保护。详见 [ADR-0010](adr/0010-explicit-federated-identity-linking.md)。

### 5.2 注意事项

- 第三方 Cookie 受限：SaaS 下产品应用分布在主域时，SDK 静默续期采用**顶层导航 + prompt=none** 或 Refresh Token，不依赖三方 Cookie。
- SSO Session TTL 默认 12h（可配），Access Token 默认 15min、Refresh Token 默认 7d（轮换 + 重放检测）。后两者由租户策略 `auth_policy.token` 配置：access 300–3600s、refresh 600–2592000s 且 ≥ 2×access；id_token 寿命固定不开放。改配置只影响新签发的凭据，refresh 轮换沿用 family 的绝对到期时间；撤销标记保留期由 `domain.MaxTokenRefreshTTL` 派生，必须覆盖最长 refresh 寿命。

> **实现状态（2026-12-11）**：RP-Initiated Logout 与 Back-Channel Logout 已落地，见 [E2 契约](contracts/E2-LOGOUT-BACKCHANNEL-CONTRACT.md)。生产 host-only Cookie、外部 HTTPS 与可信代理配置仍待部署验收（[TODO P1-B](TODO.md)）。

---

## 6. 组织与 RBAC

### 6.1 组织模型

`tenant → org（树）→ user`：

```
orgs(id, tenant_id, parent_id, name, code, path, sort_order, status)
user_orgs(tenant_id, user_id, org_id, is_primary)   -- 用户可属多部门，一个主部门
```

`path` 用物化路径（如 `/1/12/135`），便于子树查询与权限继承。组织 CRUD 在管理台，支持拖拽排序/移动（移动时重算 path 与权限缓存）。

### 6.1.1 多组织用户与管理权限（2026-11-30 已确认）

同一租户内保持一份共享用户账号、多份独立组织成员关系和独立角色授权。账号的登录标识、认证凭据和账号状态属于租户级共享身份；成员状态、组织内职务和加入信息属于具体组织成员关系。

- 组织管理员仅管理获准组织及允许子组织内的成员关系和对应组织授权。
- 暂停或移出 A 的成员身份，使该成员身份产生的权限失效，不改变 B 的成员身份、其他组织授权或独立租户级授权，也不删除共享账号。
- 暂停保留成员关系与授权记录但停止生效；恢复同一成员关系时仅恢复仍有效、未撤销且未过期的授权。移出结束本次成员关系及关联授权，保留历史；重新加入开始新的成员生命周期并重新授权，旧授权不自动恢复。
- 范围内管理员有相应动作权限时仍可查询、恢复或移出暂停成员。成员状态决定其派生权限是否有效，管理查询范围单独判断；来自该成员身份的子组织继承权限同样受状态约束，已有登录会话也必须消费新的有效性判定。
- 管理性全局停用/删除账号、重置密码/MFA、修改登录标识和用户全局下线，要求相应租户级身份管理权限；即使目标的全部组织都在管理范围内，也不授予此例外。
- 用户本人自助操作按照独立的本人认证与授权规则执行。
- 加入组织不自动获得角色，主组织不作为权限依据。
- 没有有效组织成员关系时，账号、租户和认证条件正常仍允许认证；没有独立授权时默认仅允许本人资料与安全自助，独立租户级授权继续按权限生效。移出最后一个组织或暂停全部成员身份不自动停用共享账号，登录成功不产生组织访问权限。
- 组织管理员拥有成员查询权限时，默认可查看获准范围内可见成员的完整手机号和邮箱，不要求额外联系方式查看权限；范围外用户及成员关系不返回。可查看不等于可管理性修改、绑定或解绑登录标识，后者仍要求相应租户级身份管理权限。
- 范围内成员的姓名、头像、用户名及共享账号状态默认可见，账号状态与成员状态分开展示。成员职务、加入时间等只返回获准组织内信息，组织角色另需对应角色查询权限；真实主组织在范围外时隐藏。
- 普通成员查询不返回租户级角色、全局最近登录及认证安全信息，需要对应管理查询权限；后端显式选择成员响应字段，不能直接序列化共享 User 实体而扩大可见信息。
- 共享账号建号与成员新增、组织分配由具备相应租户级权限的管理员或 HR 执行；组织管理员仅管理获准范围内已有成员。HR 职务不自动获得权限，角色管理仍受独立动作权限及可委派范围约束。
- 企业内部成员分配由获准管理员直接办理，邀请是可选能力；账号激活与首次设密独立处理，不把本人接受邀请作为基础成员加入条件。
- 姓名、头像等共享账号基本资料由本人按自助规则或具备租户级资料管理权限的管理员修改；组织管理员仅修改获准组织内的成员资料，例如组织内职务。资料读取和修改分别授权，租户级资料管理权限不自动授予账号状态、凭据或角色管理能力。

这里的“全局”仅指当前租户的所有组织及应用。成员状态、组织内职务和加入/结束时间已落在 `user_orgs`（`status`、`title`、`ended_at`），读取与导出按 [D1 契约](contracts/D1-DATA-SCOPE-CONTRACT.md) 的成员视图投影；建号、成员分配与角色委派见 [D2 契约](contracts/D2-DELEGATION-PROVISIONING-CONTRACT.md)。独立平台管理模型及受控角色委派见 §6.2.1、§6.2.2。

决策及取舍见 [ADR-0001](adr/0001-separate-account-and-organization-membership.md)，术语见 [GLOSSARY](../GLOSSARY.md)，缺陷和远端验收见 [TODO.md](TODO.md) 与 [remote-dev-env.md](runbooks/remote-dev-env.md)。

### 6.2 Casbin 组织维度

- 模型：`enforce(sub, dom, obj, act)`。
- `dom` 编码：`t:{tenantID}`（租户级）或 `t:{tenantID}/o:{orgID}`（组织级）。
- 角色绑定：`role_bindings(tenant_id, org_id, user_id, role_id, inherit)`；`inherit=true` 时对子组织生效。
- 权限继承：加载策略时按物化路径前缀把父组织角色展开到子组织域（避免运行时复杂 matcher），策略版本变更发 MQ 清缓存。
- 平台超管：`dom = system`，跨租户；租户超管：`dom = t:{id}`。
- 缓存 key（设计目标；逐元组缓存尚未实现，见 [TODO](TODO.md) 候选）：`iam:{tenant}:perm:{sub}:{dom}:{obj}:{act}`，带 policy version。
- **组 → 角色授权（2026-12-05 B3 已落地后端）**：SCIM Group 可通过 `group_role_bindings` 授予租户级角色。`packages/go/platform/groupgrant` 在策略快照加载时把组成员（含嵌套组）展开成 user subject 的标准绑定，`rbac.Enforcer` 与 `role_bindings` 的 tenant/membership 不变式不变；组绑定、组成员与组删除均在同一 `uow.Change` 中递增 `policy_version`。B3 只支持 tenant scope，org-scoped 组绑定另立 ADR（[ADR-0012](adr/0012-group-role-bindings.md)）；console-web 无组管理 UI。
- **OIDC step-up（2026-12-05 B4 已落地）**：`/oauth2/authorize` 支持 `prompt=login` / `max_age` / `acr_values=urn:iam:acr:mfa` / `login_hint` / `id_token_hint`；`acr` claim 只由真实认证方法推导，JAR 与 response_mode 变体仍不支持并在 discovery 显式声明。
- **机器身份（2026-12-05 B3 R-09 已落地）**：登记 `client_credentials` 的 confidential app 即 service account，`apps.service_account_id`（`svc_` 前缀）是机器 subject，不建 users 行、不进 SCIM。`client_secret_basic` 取 access token（无 refresh/ID token），token `actor_type=service`；机器跳过用户凭据/状态检查，但保留租户准入、client 策略与撤销。角色经 `role_bindings.user_id = svc_` 租户级绑定授予，`ValidateToken`/introspect 返回 `actor_type` 与机器 `user_id`。接口事实见 [C1 契约](contracts/OIDC-C1-CONTRACT.md)（`client_credentials`）与 [E1 契约](contracts/E1-ADMIN-CLIENT-CONTRACT.md)（应用管理）。
- **语义权限码（2026-12-06 已落地）**：`admincontract.PermissionFor(method, fullPath)` 是 HTTP 路由到权限坐标的唯一映射；`permissions.code` 是策略真相源，未声明路由 fail-closed。
- **互斥角色（SoD，2026-12-06 已落地；2026-12-30 对齐写侧与签发侧作用域语义）**：`role_exclusions` 存角色 ID 对；生效角色始终包含直接绑定与经兼容边继承的祖先。写侧（`rbac.BindingConflict`）与运行时（`CheckInOrg` / `ScopeForPolicy`）共用同一套绑定作用域规则：租户级绑定覆盖所有作用域，组织级绑定只在本组织及 `inherit=true` 的子树生效；仅当新增绑定与既有绑定存在共同作用域且命中互斥对时拒绝写入，互不相交的组织允许分别持有。任一作用域命中互斥对即拒绝该作用域的全部权限，不提升为全局拒绝。签发侧 `PermissionsForSubject` 逐作用域扣除 deny/SoD 后取可用权限码并集，跨组织 deny 不抹掉其他组织已成立的授权；租户作用域命中互斥时按 C1 契约不签发任何业务权限码。
- **ABAC（2026-11-28 已落地）**：`rbac.Condition` JSON DSL（all/any/not、eq/in/gt/contains/pr）与 `CheckWithAttributes`，deny 优先于 RBAC allow；`/api/v1/abac-policies` CRUD 与策略快照失效。

> **当前实现（2026-12-11）**：Casbin model 含 `eft`，判定为 `some(allow) && !some(deny)`；组织继承在策略加载时按物化路径展开，组织级绑定按完整路径生效。成员生命周期（`user_orgs.status` / `ended_at`）由数据范围与绑定展开消费；平台身份走独立平台授权（ADR-0002），不再按普通角色 code `superadmin` 判断。逐元组权限缓存键仍是候选能力（[TODO](TODO.md)），不为匹配文档表示而重写。

### 6.2.1 独立平台管理模型（2026-11-30 已确认）

平台账号归属受控的平台管理域，平台授权独立于业务租户角色与组织绑定。首个平台管理者由受控初始化建立，后续授予或撤销要求相应平台授权管理权限；业务租户的角色名称和普通管理接口不能产生平台身份。

平台账号凭据、MFA、状态及认证策略、身份源配置由相应平台管理权限保护。登录和认证因子组件可以复用，身份管理边界分别授权。普通租户中已有的同名角色不能自动迁移为平台授权，具体存储及受控迁移另行实施。

跨租户请求分别保留操作者身份所属域、可信主体和目标租户。普通租户主体继续维持租户一致性；已验证平台授权的主体可明确选择获准目标，业务仓储使用该目标，审计同时记录真实平台主体与目标租户。

决策及取舍见 [ADR-0002](adr/0002-independent-platform-administration.md)。平台授权已落地：平台身份不读业务角色 code，跨租户请求同时保留身份域与目标租户事实；外部部署验收见 [TODO P1-B](TODO.md)。

### 6.2.2 受控角色目录委派（2026-11-30 已确认）

业务使用权限与角色委派能力分别管理。租户侧维护角色定义、权限集合、继承关系及角色可下放的授予范围；组织管理员具备相应授予/撤销动作权限时，只能管理其可委派目录中针对已有成员的角色授权，不能修改共享角色定义。

角色与可授予范围成对判断，完整子组织继承范围不得超过该角色的目录约束，不得用多个角色交叉拼接范围，也不能通过空组织、租户角色或普通角色继承产生平台能力。来源成员生命周期继续决定组织授权是否生效。

给本人和给他人授予采用同样的动作权限、目录、成员及完整范围校验，不增加额外审批；本人目标不免除限制，也不能借授予改变可委派目录或共享角色定义。

决策及取舍见 [ADR-0003](adr/0003-controlled-role-delegation.md)，接口事实见 [D2 契约](contracts/D2-DELEGATION-PROVISIONING-CONTRACT.md)。目录、给本人授予及即时收回规则均已落地。

### 6.3 策略内存化与同步机制（已确认）

策略定义、租户配置、品牌配置和 JWKS 可以缓存于进程内存，DB 为持久化源，MQ 加速传播与失效。成员和授权的有效性必须在实际访问时由权威状态或版本证明；缓存中的旧角色不能在成功收回后继续作为允许依据。Session 存储另见 §6.4。

**2026-11-30 已确认的生效边界**：成员暂停/移出、角色授权撤销或缩权、平台授权撤销及组织范围减少，成功返回后发起的新授权判定使用新状态；无法确认状态或加载新策略时返回 503。新增权限可秒级传播，其他有效来源保留，不因组织权限变化而全局下线账号。此规则细化历史的 MQ 最终一致权衡，见 [ADR-0004](adr/0004-authoritative-permission-revocation.md)。

目标链路：

1. 实例启动按可信身份域和租户上下文加载策略，冷加载、定时重载和 MQ 回调维持同样的隔离约束。
2. 角色、目录、组织或成员变更与相应授权版本、outbox 同事务提交，不能数据已变而版本未变。
3. 初期使用数据库主库作为共享版本权威源，版本和快照数据来自一致数据库视图，再使用相应快照；过旧则重载，无法确认时 503，不用副本滞后或新版本标签包装旧数据。
4. MQ 将变更传播到各独立快照副本；消息延迟或丢失不延长已收回权限。定时对账和 TTL 用于恢复与清理。
5. 认证和授权分别确认主体、来源成员及平台授权有效性；业务仓储使用获准目标范围。外部后端的资源访问也须执行当前授权，离线验签不能单独证明角色撤销已生效。

**当前实现与缺口**：

管理端不直连 broker；审计与策略失效经事务 outbox 交给 worker relay 发布。同事务 outbox、worker relay、幂等消费、临时提示队列及审计链头事务见 [ADR-0011](adr/0011-transactional-events-and-authoritative-policy.md)。MQ 用于传播及任务交付，不承担即时收回的唯一真相；实现见 [F1](contracts/F1-EVENT-DELIVERY-CONTRACT.md) / [F2](contracts/F2-DELIVERY-RECEIPT-CONTRACT.md) 契约，真实 broker 故障验收仍属 [TODO P1-B](TODO.md)。

- auth-service 的 `internal/policysnapshot` 与 `rbac.Enforcer` 集中处理策略，快照按租户版本对账并在失效时重载；判定路径每次确认权威 `policy_version`。
- admin-apiserver 的 `internal/auth.Middleware` 一次解析路由语义权限、目标组织与请求属性，经单跳 gRPC 委托 auth-service 判定并复核独立平台授权；成功后直接绑定目标租户、主体、身份域、平台授权与组织上下文，再进入数据范围门禁。管理端自身不保存策略真相；数据范围、目标租户与成员投影按 D1/D2 契约执行。
- 角色、目录、成员与组织写路径在同一 `uow.Change` 中递增 `policy_version` 并写 outbox（ADR-0011）；MQ 只传播失效提示，消息丢失由版本对账兜底。
- 租户权威行锁按需获取：`uow` 仅在策略变更（含 `ExecuteWhen`）、`OperationID` 幂等回执或显式 `Serialize` 事务中锁 `tenants` 行，普通审计写只读租户行，不串行化同租户写入；Worker 投递计划改为按事件锁定 `consumer_receipts` 收据行（同事件串行、不同事件并发），空目标且已有匹配收据、无待重试记录时只读跳过，遗留 pending/failed/unknown 记录仍进入计划取消。
- 运营状态保留清理由 worker 定期分批执行（默认保留 30 天）：仅删除已发布且无未完成投递的 outbox 事件、终态投递记录、保留期外的消费收据与操作回执；未发布 outbox、可重试投递及其原始事件和收据不被清理。审计事实与哈希链保留在 `audit_logs`/检查点，不随运营状态清理；保留期同时是操作幂等与旧消息重放窗口，详见 [F2 §4](contracts/F2-DELIVERY-RECEIPT-CONTRACT.md)。
- `platform/deliveryledger` 统一 Webhook 测试载荷、可订阅事件目录与通配匹配、消费收据、独立投递记录、租户级投递查询及四类运营表清理。管理端只记录订阅配置和 outbox 事件；worker Dispatcher 必须装配持久账本，经计划、外部发送、结果记录与未完成目标复核交付，不提供绕过账本的发送路径。审计 adapter 在原链头事务中使用共享收据认领；重试扫描经处理函数回调 Dispatcher，platform 不依赖应用代码。
- 多副本消费竞争、消息丢失演练与 HA 仍属 [TODO P1-B](TODO.md) 外部验收，不以本地单测替代。

### 6.4 Session 存储决策（已确认：Redis）

Session / SSO Session / Refresh Token / auth code、验证码、限流计数器、密码错误锁定全部存 **Redis**，不放进程内存（**2026-11-29 已兑现**：生产 OIDC 不再装配内存 code/refresh store，全切 `onetime.Credential` + `RedisBackend`，并有源码级装配断言守护；）：

| 场景 | 纯内存方案 | Redis 方案 |
|---|---|---|
| 滚动发布 / Pod 重启 | 所有用户被踢下线 | 会话无感 |
| 多实例水平扩展 | 需 sticky session 或全量广播；新实例无数据 | 天然共享 |
| 实例宕机 | 该实例会话全丢 | 无影响 |
| 活动写入频率 | 每次活动更新 `last_active_at`，广播形成风暴 | 直接写，无广播 |

认证路径瓶颈是 bcrypt（约 200ms），Redis 一次 GET 亚毫秒级，优化 Session 存储对整体延迟影响可忽略。保持 auth-service 无状态是其水平扩展的前提。
- 可选优化（**不建议首期做**）：本地 L1 可以缓存会话内容，但每次使用仍需权威有效性校验；短 TTL 和 MQ 不能延长已经成功撤销的会话。
- Redis 故障时，密码校验本身不能替代会话、因子使用和提交状态。所需权威状态无法确认则返回 503，不签发临时内存凭据、不绕过 MFA/撤销；只有全部安全状态和正式提交能力仍可用的路径才能继续。通知任务可持久排队，不将通知失败当作认证已完成。

---

## 7. 身份标识与通知 Provider

### 7.1 双主标识

- `users(username, phone, email, ...)`，`phone` 与 `email` 均 unique（租户内），均可作为登录标识；登录时按格式自动识别。
- 注册需验证：手机号短信验证码 / 邮箱验证码；可配租户策略「必须验证其一/两者」。
- 用户名可选（默认用手机号），展示名、头像等基础字段齐备。

### 7.2 可插拔 Provider

```go
type SMSProvider interface {
    SendCode(ctx context.Context, phone, code string) error
}
type EmailProvider interface {
    SendCode(ctx context.Context, email, code string) error
}
```

- M1 实现阿里云短信 + 阿里云邮件推送。
- 配置 `SMS_PROVIDER=aliyun|tencent|smtp`，新增云厂商只需加 adapter，业务代码不变。
- 验证码存 Redis（`iam:{tenant}:code:{target}`），限频 + 尝试次数限制；发送事件异步走 worker，不阻塞认证请求。

---

## 8. 协议扩展性

M1 只实现 OIDC/OAuth2（Authorization Code + PKCE、Client Credentials、Refresh Rotation）。统一内部模型 `Identity → SSO Session → Claims → Token`；协议层只做入站解析与出站映射。

```go
type ProtocolAdapter interface {
    Authorize(ctx context.Context, req AuthRequest) (AuthResult, error)
    Exchange(ctx context.Context, req TokenRequest) (TokenSet, error)
}
```

实际目录为 `oidc/`（OIDC/OAuth2）与 `federation/`（SAML/CAS/LDAP/社交 IdP）；新增协议在 `federation.Provider` 内适配，不改 usecase 层。

---

## 9. 数据模型（核心表）

| 表 | 关键字段 |
|---|---|
| `tenants` | id, code, name, status, domain, storage_mode, auth_policy, password_policy, **policy_version** |
| `orgs` | id, tenant_id, parent_id, path, name, code, sort_order |
| `users` | id, tenant_id, username, phone, email, password_hash, status, mfa_enabled, last_login_at |
| `user_orgs` | tenant_id, user_id, org_id, is_primary |
| `identities` | tenant_id, user_id, provider, external_id（预留联邦身份） |
| `roles` / `permissions` / `role_bindings` | tenant_id, org_id, code, resource, action, inherit |
| `apps` | tenant_id, client_id, secret_hash, redirect_uris, grant_types, allowed_origins |
| `tenant_brandings` | tenant_id, config_json, version, published_at |
| `audit_logs` | tenant_id, actor, action, target, ip, created_at |
| `webhooks` | tenant_id, url, events, secret |

所有租户表带 `tenant_id` 与复合索引 `(tenant_id, ...)`；迁移用 Goose/Atlas，与代码同仓。Session / SSO Session / Refresh Token / auth code 不建关系表，全部存 Redis（§6.4）；一次性事务走 `onetime.Credential`。

---

## 10. 基础设施抽象

```go
type Store interface { Tenant(ctx context.Context) ... }       // GORM, MySQL/Postgres 方言
type Cache interface { Get/Set/Del(ctx, key, val, ttl) ... }   // go-redis
type Queue interface { Publish/Subscribe(ctx, topic, event) }  // rabbitmq / kafka / redis-stream
```

驱动由配置选择：`DB_DRIVER=postgres|mysql`、`MQ_DRIVER=rabbitmq|kafka|redis`。业务代码只依赖接口。密码哈希 bcrypt cost ≥ 12（可选 Argon2id），密钥 KMS/AES-GCM 加密，不落日志。

**存储分层**（见 §6.3/§6.4）：Redis 存有状态的热数据（Session、验证码、限流）；进程内存存只读的策略快照（Casbin、租户配置、品牌、JWKS），DB 持久化 + MQ 失效 + 版本对账。由 `packages/go/platform/cache` 封装 L1（进程内 LRU）+ L2（Redis）两层与失效广播。

---

## 11. SDK 与 CLI

| 包 | 能力 |
|---|---|
| `@iam/sdk-js` | OIDC PKCE、托管登录（含会话过期标记）与回调完成、通用托管页面链接、RP-Initiated Logout URL、Token 存储/刷新、`prompt=none` 静默登录、租户发现 |
| `@iam/sdk-react` | `<IamProvider>`、`useAuth()`、路由守卫；`AuthTransaction` 提交事务深模块（`submit(intent)` 结果态：`success` / `mfa-required` / `captcha-required` / `failed` / `ignored`（在途重入丢弃）；状态是不可变快照，经 `subscribe` 同步通知，React 用 `useSyncExternalStore` 订阅；协议见 [C2 契约](contracts/C2-AUTH-CONTRACT.md)） |
| `@iam/ui` | 自研品牌视图（`BrandingView` / `LoginFormView` / `Card`）与主题变量，托管页与管理台预览共用 |
| `iam-sdk-go` | 集中鉴权 gRPC/HTTP 客户端、标准 net/http 资源端中间件、tenant/org context |
| `iamctl` | 租户初始化、client 注册、品牌配置 pull/push、migrate、secret rotate |

`iamctl` 支持配置即代码：租户把品牌配置纳入自己仓库，GitOps 管理。

`AuthTransaction` 在宿主启用租户发现时先按邮箱读取租户及其安全策略，再选择登录端点；同一邮箱的验证码续提复用发现结果，换邮箱重新发现，显式租户不被覆盖。事务固定本次认证的租户，后续 MFA、Passkey 与授权使用相同租户；运行配置重建客户端不能改变正在进行的认证。`mfa` 与 `mfaConfirm` 共用挑战归一化器，重签更新 token 与可用因子，受限目的不能降级；系统错误保留挑战供重试，挑战耗尽清除绑定视图。

`IamProvider` 通过 `screen` 绑定宿主路由：外部页面切换清除视图并推进结果代次，模块发起的 MFA/邮箱验证续接保留已发布状态，同一页面重复绑定幂等。`reset()` 同样废弃旧结果，但在途提交结束前保持 `busy` 并拒绝重入；旧响应不能写入新页面或执行导航。托管页无需挂载重置或一次性 token 闸门，邮箱验证在 StrictMode 重复 effect 中仍只发起一次在途请求。

> **实现状态（2026-12-11）**：上表是能力清单。Go SDK 已提供 `Authorizer`（gRPC）与 `HTTPIntrospector`（HTTP，调用 `POST /oauth2/authorize-check`）+ `Require` 中间件；JS SDK 不承担资源端判定。**不做本地 JWKS 验签**：本地验签会造成策略快照分叉、权限收回延迟，与 ADR-0004 冲突。旧 `/api/v1/introspect` 与 JS `introspect()` 已删除；RFC 7662 token 元数据端点为 `POST /oauth2/introspect`。跨模块集成测试用真实 handler + 决策器验证 wire 与拒绝语义。

---

## 12. 安全与合规基线（推荐值）

| 项 | 基线 |
|---|---|
| 审计日志 | 在线 180 天，冷归档 2 年（租户可配） |
| 密码 | bcrypt cost 12 / Argon2id；不强制 90 天更换（NIST），等保场景可开关 |
| 登录保护 | 5 次失败锁定 15 分钟；风险触发验证码 |
| 传输 | 全站 HTTPS + HSTS |
| 存储 | 手机号/邮箱加密存储（AES-GCM）或脱敏展示；密钥 KMS 管理 |
| 会话 | Access 15min / Refresh 7d（轮换+重放检测）/ SSO 12h |
| Web | PKCE 强制、禁用 implicit、state/nonce、HttpOnly+Secure+SameSite Cookie |
| 开发 | 参数化 SQL、输入白名单、输出编码、日志脱敏、生产关闭详细错误 |
| 对齐 | 等保二级：身份鉴别、访问控制、安全审计、数据完整性与保密性 |

---

## 13. Monorepo 目录

目录分类、代码依赖方向和读取顺序的唯一维护点是 [AGENTS.md](../AGENTS.md) §2～§3。本文只保留设计约束：`apps/` 放可独立部署的服务与前端，`packages/` 放可复用库，`docs/` 放设计/决策/契约/状态；`packages/` 不得反向依赖 `apps/`，跨应用共享代码只能进 `packages/`。

---

## 14. 演进路线

> 本表只划分阶段范围，不表示完成状态；当前交付状态见 §15。

| 阶段 | 范围 |
|---|---|
| M1 | 租户+组织模型、OIDC/账密、托管通用页面（品牌白标）、SSO 静默认证与单点登出、用户/角色/应用/品牌管理、Postgres+Redis、阿里云通知、Go/JS SDK、iamctl |
| M2 | MFA、审计中心、Webhook、RabbitMQ 抽象、组织树权限继承完善、私有化 Helm 包 |
| M3 | SAML/CAS/LDAP/社交 IdP + 标准 SCIM 2.0、WebAuthn、Kafka/Redis 队列适配、MySQL 适配 |
| M4 | 细粒度 ABAC、运营分析基础、企业定制基础、多区域地域亲和；跨区复制/流量调度/故障切换属部署拓扑，需云厂商方案确定后纳入 |

---

## 15. 当前交付状态（2026-12-31）

> 本节只回答“现在有什么、依据是哪份契约”，不保留逐轮过程日志；需要追溯某次改动的命令、日志和中间结论时查 git 历史。状态分三类：**已验收** = 真实依赖下通过；**已实现，外部验收待** = 代码与本地测试完成，外部环境未验；**未实现** = 见 [TODO.md](TODO.md)。

| 能力 | 状态 | 现行依据 |
|---|---|---|
| 租户、组织、用户与成员生命周期 | 已验收 | [D1](contracts/D1-DATA-SCOPE-CONTRACT.md)、[D2](contracts/D2-DELEGATION-PROVISIONING-CONTRACT.md)、[E1](contracts/E1-ADMIN-CLIENT-CONTRACT.md) |
| SCIM 2.0 用户/组列表查询下推 | 已实现，真实 PG/MySQL 大数据量验收待 | 常见过滤/计数/排序/分页下推 SQL（固定 4～5 条查询、仅水合当前页）；派生属性与复杂表达式回退全量扫描；scim 包等价性与 5 万规模压测入口（需 `TEST_PG_DSN` / `SCIM_PERF_TEST`） |
| 运营概览审计聚合 | 已实现，真实 PG/MySQL 大数据量验收待 | 审计总数、成功/失败、登录与按日趋势、Top Actions 按双库方言在 SQL 侧聚合（无 10,000 条行数截断）；>10,000 条回归需 `TEST_PG_DSN` / `TEST_MYSQL_DSN` |
| OIDC/OAuth2 核心（授权码 + PKCE、Refresh 轮换、Userinfo、JWKS） | 已验收 | [C1](contracts/OIDC-C1-CONTRACT.md)、[C2](contracts/C2-AUTH-CONTRACT.md)、§16.8（签名密钥生命周期跨副本权威版本复核） |
| OAuth2 授权与同意续接模块 | 已实现，外部验收待 | §5.1.4；PAR、SSO 与非 SSO 事务、当前认证保证复核、scope 收窄、共享登出通知和账号 HTTP adapter 已通过本地回归；真库验收见 [TODO P1-B](TODO.md) |
| 机器身份（`client_credentials` service account）的签发与验签 | 已实现，真实 PG/Redis 验收待 | §6、[C1](contracts/OIDC-C1-CONTRACT.md) |
| SSO、静默认证、单点登出与 Back-Channel | 已验收 | [C2](contracts/C2-AUTH-CONTRACT.md)、[E2](contracts/E2-LOGOUT-BACKCHANNEL-CONTRACT.md) |
| 持久凭据代际与撤销范围（account/session/family/token） | 已验收 | [C3](contracts/C3-REVOCATION-REFRESH-CONTRACT.md) |
| 会话列表凭据代际过滤 | 已实现，真实数据库基准待 | §5.1.1（单次 `ListByUser` 只读取一次权威账号状态后比较各会话代际，停用/存储故障/跨租户 fail-closed；查询计数回归与 `R21_PERF_TEST` 真库基准入口） |
| MFA（TOTP/Passkey/恢复码）与受限恢复 | 已实现，外部验收待 | [C2](contracts/C2-AUTH-CONTRACT.md)、§5.1.5；统一认证完成模块的挑战归属保护、重签、验证结果恢复与登录交付，以及会话生命周期的限流、因子策略、事务审计和近期认证窗口已通过本地回归；PG/MySQL 审计回滚与真实 Redis 见 [TODO P1-B](TODO.md) |
| 外部身份绑定（OIDC/SAML/CAS/LDAP/社交），JIT 默认关闭 | 部分实现 | [C4](contracts/C4-FEDERATED-BINDING-CONTRACT.md)；新条款受限确认见 [TODO P1-A](TODO.md)，真实外部 IdP 见 P1-B |
| SAML IdP 发起单点登出（SLO）与重放保护 | 已实现，真实外部 IdP 待验收 | [C4 §8](contracts/C4-FEDERATED-BINDING-CONTRACT.md)、[E2](contracts/E2-LOGOUT-BACKCHANNEL-CONTRACT.md)；模拟 IdP 验签、多设备/SessionIndex、跨租户、重放、撤销故障回归 |
| 联邦登录分域回跳与一次性继续授权 | 已实现，真实分域浏览器待验收 | [C4 §9](contracts/C4-FEDERATED-BINDING-CONTRACT.md)、§4.2；可信回跳/开放重定向、回调标记与 pages-web 继续授权回归 |
| RBAC（组织维度、deny 优先、SoD、组→角色、受控委派） | 已验收 | [ADR-0003](adr/0003-controlled-role-delegation.md)、[ADR-0012](adr/0012-group-role-bindings.md)、[D2](contracts/D2-DELEGATION-PROVISIONING-CONTRACT.md) |
| 独立平台管理域与跨租户目标 | 已实现，外部部署待验收 | [ADR-0002](adr/0002-independent-platform-administration.md) |
| 管理端单跳授权与完整上下文绑定 | 已实现，外部验收待 | §6.3、[ADR-0002](adr/0002-independent-platform-administration.md)、[D1](contracts/D1-DATA-SCOPE-CONTRACT.md)、[ADR-0015](adr/0015-tenant-only-org-tree-mutations-and-route-data-scope.md)；单层中间件的组织优先级、可信属性、身份/目标分离与拒绝路径通过本地回归，跨服务验收见 [TODO P1-B](TODO.md) |
| 数据范围、完整成员视图与成员分配模块 | 已实现，外部验收待 | [D1](contracts/D1-DATA-SCOPE-CONTRACT.md)、[D2](contracts/D2-DELEGATION-PROVISIONING-CONTRACT.md)、[ADR-0001](adr/0001-separate-account-and-organization-membership.md)、[ADR-0015](adr/0015-tenant-only-org-tree-mutations-and-route-data-scope.md)；成员服务统一列表/详情/导出的锁定状态投影与成员关系读写，分配事务复核当前权限，`authhost` 统一远端锁定状态、解锁与邮箱验证适配；全路由、真库与跨服务验收见 [TODO P1-B](TODO.md) |
| 管理端事务事件接线 | 已实现，外部验收待 | [ADR-0011](adr/0011-transactional-events-and-authoritative-policy.md)、[G 部署契约](contracts/G-DEPLOYMENT-CONTRACT.md)、§6.3；管理端启动不依赖 broker，审计与策略失效统一经事务 outbox；本地装配与事务回归覆盖，真实部署见 [TODO P1-B](TODO.md) |
| 事件 outbox、审计链、通知与 Webhook | 已实现，外部验收待 | [F1](contracts/F1-EVENT-DELIVERY-CONTRACT.md)、[F2](contracts/F2-DELIVERY-RECEIPT-CONTRACT.md)、§6.3；共享 `deliveryledger` 统一载荷、事件目录、收据与投递记录，Dispatcher 强制账本；目录隔离、缺依赖拒绝发送及响应字段本地回归通过，真实 broker/HA 与跨服务复跑见 [TODO P1-B](TODO.md) |
| 审计链校验与检查点导出 | 已实现，多租户/大链路压测待 | [F2](contracts/F2-DELIVERY-RECEIPT-CONTRACT.md)（管理端单遍全链校验并显式区分链头/检查点；导出按已签名检查点增量校验且 fail-closed；worker 按租户独立超时；篡改/截断/并发追加/检查点不可用回归与 `R20_PERF_TEST` 压测入口） |
| 运营状态保留与清理 | 已实现，外部验收待 | [F2 §4](contracts/F2-DELIVERY-RECEIPT-CONTRACT.md)、§6.3；`deliveryledger` 拥有清理实现，worker 负责调度；分批、固定截止点、双库 SQL 与未完成投递保护本地回归通过，真实 PG/MySQL 大批量清理见 [TODO P1-B](TODO.md)；`000042` 清理索引与 `R22_PERF_TEST` 真库压测入口 |
| PAR（RFC 9126）、AS Metadata、RFC 7662 introspect | 已实现，外部验收待 | §18、[ADR-0013](adr/0013-resource-owned-permissions-and-audience-verification.md) |
| 权限点归属、audience 域名验证与授权面 | 已实现，外部验收待 | [ADR-0013](adr/0013-resource-owned-permissions-and-audience-verification.md)、[权限点契约](contracts/PERMISSION-POINT-CONTRACT.md)、§18；共享 `authz` 模块的单次验签、资源受众/租户隔离、DPoP 与管理模式边界已通过本地回归，双库/HA 见 [TODO P1-B](TODO.md) |
| 验证码双轴与登录风控 | 已实现，真实 Redis 限流待验收 | §19 |
| 应用级品牌覆盖 | 已实现 | [ADR-0014](adr/0014-app-level-branding-overlay.md)、[品牌契约](contracts/APP-BRANDING-CONTRACT.md)、§20 |
| 配置字段加密（OIDC 签名私钥、IdP 与 Webhook 凭据） | 已实现，外部部署待验收 | [G 部署契约](contracts/G-DEPLOYMENT-CONTRACT.md) §1、§6.3 |
| 邮件/短信通道 | 已实现，真实收件/DNS/退信/配额待验收 | [邮件验收清单](runbooks/email-delivery-acceptance.md)、[TODO P1-B](TODO.md) |
| 浏览器认证导航通用错误页（授权/联邦/SAML/登出） | 已实现，外部验收待 | §4.2；公共 HTTP 层及 pages-web 错误态回归 |
| 托管页与管理台前端 | 已实现，外部验收待 | §4.2～§4.3、§11；认证事务的租户连续性、MFA 重签和页面切换在途保护通过 SDK 与 React 本地回归；控制台统一读取、写入与单对象草稿的本地回归覆盖取消、集合失效、对象切换、写响应应用及写入状态隔离；控制台 OIDC 与页面链接复用 SDK，共享刷新与凭据故障通过本地单测；[浏览器回归](../apps/console-web/e2e/oidc-session.spec.ts) 覆盖 Userinfo 401 刷新恢复、网络/503 后保留同次请求 ID 并重试、单次过期跳转与签名回调恢复原页面、失败回调清理和安全文案；真实依赖全链路见 [TODO P1-B](TODO.md) |
| DPoP、device_code、token_exchange 等协议补齐 | 部分实现 / 未实现 | [TODO P1-A](TODO.md) |
| Helm/K8s、gRPC mTLS、MySQL 业务 profile、多副本 HA | 未验收 | [G 部署契约](contracts/G-DEPLOYMENT-CONTRACT.md) §4、[TODO P1-B](TODO.md) |

M1 的模块 0～10 基础能力均已交付；本表只按“对外的能力边界”汇总，不按开发批次罗列。§18～§20 是三次关键改造的现行事实（授权面、验证码、应用品牌），不是历史日志。

---

## 16. 常见 IAM 议题补充

> 以下保留原始设计议题，2026-11-30 已按用户确认及授权默认选择补齐核心规则。**【推荐默认】**表示已选定的项目默认值，**【远期】**表示尚未纳入基础链路；具体实现和验收状态以 [contracts/](contracts/README.md)、[TODO.md](TODO.md) 与代码为准。

### 16.1 会话与设备策略（回应"同设备是否只允许一个登录"）

> **实现状态（2026-12-05，B5 / R-16）**：§16.1 原「【已确认 v0.3】」矩阵为**设计目标，非已实现事实**。
> 当前真正落地的只有 `multi`（并发上限 `max_sessions`，默认 10，超出踢最旧）、
> `idle_timeout`、`absolute_timeout` 三项，且策略值只接受 `multi`（见 `domain.LoginPolicy`）。
> `latest_only`、`one_per_device`、用户自助配置、`device_id` / `fingerprint_hash` / `status`
> 均为【远期】。会话权威存储是 Redis（见 §6.4），**没有 `sso_sessions` 关系表**，
> 原「数据模型」一节中关于该表的描述不成立，以 `sso.Session` 结构与共享契约为准。

**【设计目标 v0.3（部分未实现）】** 不做一刀切硬限制——浏览器多标签、多浏览器、Web 与 App 同时在线都是正常场景。**租户设置默认策略与允许范围，终端用户可在个人中心自行配置**（如 `multi ↔ latest_only`），设备指纹分模块逐步实现。策略矩阵：

| 策略 | 含义 | 适用 |
|---|---|---|
| `multi`（默认） | 允许多设备在线，限制并发会话总数（默认 10，超出踢最旧） | 一般企业应用 |
| `latest_only` | 新登录踢掉该用户所有旧会话 | 高安全 / 财务系统 |
| `one_per_device` | 同一 `device_id` 新登录踢旧会话，不同设备互不影响 | 中等安全，需设备指纹 |

- 设备识别：客户端首次登录生成 `device_id`（UUID，存本地），服务端记录 `fingerprint_hash`（UA/时区/语言等，需隐私合规评估）、`last_ip`、`last_active_at`。
- 租户级配置 `login_policy`：`max_sessions`、`session_policy`、`idle_timeout`、`absolute_timeout`、`remember_me`。
- 用户自助「活动设备」列表 + 手动下线；管理台可强制下线、全局登出。
- 数据模型：会话设备字段（`device_id` / `fingerprint_hash` / `last_active_at` / `status`）落在 Redis 会话结构，不新增 `sso_sessions` 关系表。

**【已确认 v0.3】** 默认 `multi`（上限 10）；租户可配允许范围；用户可自行调整；`device_id` 记录 M1 做，指纹采集与 `one_per_device` 后续模块做。

### 16.2 账号生命周期

- **【已确定】** 默认由具备租户级权限的管理员/HR 建号并分配组织；开放注册及邀请可选且默认关闭，邀请不作为内部成员加入前提。组织管理员仅管理已有成员。
- **【推荐默认】** 软删除 + 数据保留期（默认 180 天）；账号停用即时失效所有会话；离职停用对接 SCIM/HR 同步（M3）。
- **【推荐默认】** 用户自助：改密、改绑手机/邮箱（需原凭据 + 新凭据双重验证）、找回账号；首登强制改密（可配）。
- **【推荐默认】** 锁定后自助解锁走验证码，或管理员解锁；解锁事件进审计。

### 16.3 凭据与密码

- **【已实施】** 密码策略：长度 ≥ 8（上限 128），复杂度四项默认关闭、租户可显式开启；密码历史默认最近 5 次不可重用（`history_count=0` 显式关闭），无强制 90 天更换。默认遵循 NIST SP 800-63B：长口令短语优先于字符类别组合。
- **【已实施】** 密码泄露检测：`domain.OfflineLeaked` 内置 SHA-1 弱口令字典；`platform/passwordleak` 支持 HIBP k-anonymity（只发 SHA-1 前 5 位，端点 `/range/{5-hex}`）。`PASSWORD_LEAK_MODE=offline|hibp`：离线是显式模式；HIBP 侧任何无法完成的查询（远端故障、超时、非 200 状态含 404、响应被截断）都返回 503，绝不静默判为未泄露。
- **【已确认 v0.3】** 错误锁定：默认 5 次失败锁定 15 分钟，次数/时长/递增倍数租户可配；锁定事件进审计并通知用户；支持管理员解锁与自助验证码解锁。
- **【已实施】** 重置 Token 只允许一次改密，默认 15 分钟有效、期限可由租户策略配置；同一输入可确认已提交结果，不能再次改密或延长期限。重置成功作废全部旧代际认证并通知用户，完成与故障语义见 §16.3.1。
- **【已实施】** 邮箱验证 Token 绑定签发时的目标邮箱，默认 24 小时有效；验证由 Completion 在数据库条件提交中只标记仍匹配且未验证的邮箱，回执保证响应丢失可恢复、同令牌不重复变更也不验证改绑后的新邮箱，语义见 §16.3.2。
- **【已实施】** 哈希算法支持配置切换（默认 SHA-256 预哈希 + bcrypt；`PASSWORD_HASH_ALGORITHM=argon2id` 切换 Argon2id），参数经部署契约注入，哈希串自描述；旧格式仍可校验并在下一次成功认证时透明升级。

### 16.3.1 恢复完成（2026-12-07）

- **模块与 seam**：`accountrecovery.Service.Reset` 保留原有调用 interface；`Completion` 拥有恢复完成的持久提交和回取，生产 database adapter 与确定性 memory adapter 跨同一 seam。输入校验、账号资格、历史校验与完成结果的 locality 收进恢复模块。
- **单次与重试**：恢复权按租户、用途、最新链接和原 TTL 校验；校验失败或未提交的存储失败不提前消费链接。恢复令牌摘要标识同次操作，回取时用当前账号的密码哈希验证同一输入；回执仅保存完成代际，不保存原始令牌、密码、密码哈希或额外的低成本密码校验值。原期限内同链接、同密码只回取已完成结果；不同密码、过期或被替代链接不能再次使用。
- **同事务提交**：复用 `uow.Execute` 的 `operation_records`、租户串行化与 outbox；锁定当前账号后校验密码历史，以锁定行的旧哈希归档。新密码、历史、一次凭据代际递增、`account.password_reset` 审计事实和回执一起提交；不递增无关策略版本。恢复完成使用原生 `audit.logged` 信封，outcome 为 `success`，保留现有 Webhook 订阅和载荷格式；worker 生成审计行，不另发重复改密审计。
- **通知与清理**：已发布品牌可读取且可渲染时，改密通知 envelope 同事务入 outbox，响应丢失后的重试不重复入队；品牌读取/渲染失败取消通知并独立记录投递失败，不使用默认品牌冒充事实。同步邮件 adapter 在完成后才发送。旧凭据的权威失效由同事务代际递增承担；Redis 清理只删除旧代际会话，失败可观察且不把已提交改密改判为失败，也不删除后来建立的新代际登录。
- **故障结果**：账号存储、历史、outbox 或回执无法确认时返回 503；账号不存在/不可认证或恢复权无效为校验错误。提交结果未知保留恢复权，重试查询持久回执；回取还检查当前账号状态和凭据代际，不能确认已被后续改密、全局作废或停用取代的结果。
- **验证**：恢复 interface 的同链接纠正输入、503 重试、过期/替代链接、旧结果拒绝与新会话保留；真实 PostgreSQL 覆盖密码/历史/审计/回执失败回滚、进程重建与响应丢失回取、独立 adapter 并发仅提交一次。数据库与 Redis 不构成分布式事务；memory adapter 不作为 SQL 回滚的证明。遵循 ADR-0005 与 ADR-0011。

### 16.3.2 邮箱验证提交（2026-12-30）

- **模块与 seam**：`accountrecovery.Service.VerifyEmail` 复用 `Completion`；生产 database adapter 与确定性 memory adapter 跨同一 seam。令牌校验只使用 `Inspect` 证明原 TTL 内仍是最新恢复权，不在数据库提交前消费链接。
- **条件提交与回执**：锁定当前账号后，仅当账号可用、邮箱仍匹配令牌绑定的目标地址且尚未验证时，条件更新 `email_verified_at` 并递增资料 `version`；不改变凭据代际或策略版本。`account.email_verified` 审计事实、outbox 信封与 `operation_records` 回执同事务提交，回执仅保存目标邮箱摘要，不保存令牌、邮箱明文或凭据材料。
- **重试与改绑**：账号、审计或回执失败整体回滚并返回 503，原链接可重试；提交成功但响应丢失时，同令牌回取已完成结果且不重复变更。改绑邮箱后旧令牌不能验证新邮箱；账号停用、删除或恢复权过期、被新链接替代时不能确认旧结果。
- **验证**：内存与真实 PostgreSQL 覆盖提交前失败、提交后响应丢失、进程重建回取、并发独立 adapter 仅提交一次、改绑前后旧令牌拒绝与条件更新冲突；令牌在数据库提交前不被消费。

### 16.4 MFA

- **【已确定】** 正常 MFA 为密码+TOTP、密码+有效安全密钥断言或本次 UV 成立的独立 Passkey；短信/邮件不作为本项目正常 MFA 基线，验证过的通知/恢复通道独立管理。恢复码采用至少 128 位随机数，初始批次 10 个，单次使用。
- **【已确定】** 身份域最低策略和用户加强设置用于完成认证；组织/应用/资源要求在对应访问时可进一步提高并触发补充认证，不能降低身份域最低要求。平台域默认强制 MFA，组织策略不由普通成员资料修改接口更新。
- **【已确定】** 因子绑定/解绑和恢复需要近期真实认证及对应权限；首次强制绑定、恢复先处于受限事务。详细生命周期及故障语义见 §5.1.5 和 ADR-0009。新设备/异地风险规则作为后续加强，不能替代最低要求。
- **【已实施】** 会话内 MFA step-up 与确认认证器通过 `sessionissue.Issuer.Rotate` 轮换当前会话：先签发新会话，再按公开句柄精确回收原会话，不影响同用户其它设备；TOTP 确认递增凭据代际后同时清理该用户旧代际会话记录。旧会话回收失败只告警，不撤销已交付的新会话。

### 16.5 风控与账号枚举防护

- **【推荐默认】** 限流三维：IP、账号、租户；递增延迟 + 验证码；异地登录告警（纯规则，不上 ML）。
- **【已确认 v0.3】** M1 自建图形验证码（Go 生成 PNG + Redis 校验，5 分钟有效），实现 `CaptchaProvider` 接口；阿里云无痕/滑块作为后续 adapter，配置切换。触发时机：登录失败 N 次后、注册、找回密码、改绑、高风险操作。
- **【重要·推荐默认】** **账号枚举防护**：
  - 登录失败统一返回"账号或密码错误"，不区分账号是否存在。
  - 注册/改绑/找回密码无论账号存在与否返回相同提示，发送动作异步化以抹平耗时差异。
  - 错误日志不记录明文账号与密码。

### 16.6 授权进阶：数据权限（企业系统高频需求）

功能权限（RBAC）之外，企业系统普遍需要"**只能看本部门及子部门数据**"这类数据范围控制。

- **【已确定】** IAM 提供**标准数据范围模型**，IAM 自身仓储执行组织范围过滤；外部业务系统按可信范围和当前权威授权实施过滤，IAM 不持有其业务数据：
  - `ALL` / `DEPT` / `DEPT_AND_CHILD` / `SELF` / `CUSTOM`
  - 结合组织物化路径 `org.path` 生成过滤条件（如 `org_id IN (子部门集合)`）。
- **【远期】** 权限申请审批流、临时提权（带过期时间）、委托代办、ABAC 扩展/ReBAC。基础 ABAC 与互斥角色 SoD 已交付。

### 16.7 审计与合规

- **【推荐默认】** 审计日志防篡改（哈希链）、不可删除；敏感操作二次确认；登录/登出/权限变更/品牌发布全量记录。
- **【已实施】** 用户协议与隐私政策版本化：`terms_versions` 保存内容、SHA-256 指纹与生效时间；`user_terms_acceptances` 记录版本/IP/UA/时间。注册须一次性同意全部生效版本，条款更新后未同意用户在登录时被拦截；同意事件进入审计。版本由平台启动 seed 发布（幂等、不覆盖历史），页面展示由 `GET /api/v1/terms/active` 提供。
- **【已实施】** GDPR 数据导出与遗忘权：`GET /api/v1/me/data-export`（JSON/CSV）与 `POST /api/v1/me/deletion-request` 只接受可信 SSO 会话，删除请求还要求近期真实认证（15 分钟窗口，失败 401 `reauthentication_required`）；导出剔除密码哈希、TOTP 密文、恢复码摘要和 token，审计视图对 IP/UA 脱敏。删除请求在同一数据库事务内登记 `deletion_requests`、软删用户、递增凭据代际、推进 `policy_version` 并写入持久审计事实（审计失败整体回滚、可凭原会话重试）；提交后再清理 Redis 会话，清理失败仅记录告警且因代际失效不可再用；重复/并发请求幂等重放原保留期。默认 180 天后 worker 定时任务硬删业务数据并同样推进 `policy_version`，`deletion_requests` 与审计哈希链作为事实保留。
- **【远期】** 合规报表导出。

### 16.8 联邦与协议（预留，M3 落地）

- **【已确定】** 外部协议仅声明实际实现且验收的入口；JIT 默认关闭，开启也不自动建立组织/角色授权。外部 Claim 及保证映射只能由受控配置维护。
- **【已确定】** 多 IdP 通过稳定来源主体和明确双向身份确认绑定同一账号，不按邮箱隐式合并，不以存在登录态替代近期真实认证。见 ADR-0010。
- **【重要·推荐默认】** **签名密钥轮换**：JWKS 多 key 并存（`kid` 区分），90 天轮换，旧公钥保留至所有 Token 过期；SDK 缓存 JWKS 并支持失败重试与应急吊销。
- **【已实施 2026-12-30】** **密钥生命周期跨副本一致性**：生产轮换/吊销/清理入口为 `KeyManager.RotateKey` / `RevokeKey` / `PruneExpiredKeys`（当前未暴露 HTTP 管理端点，由内部运维调用），持久化层 `jwks_keys` 是权威事实。每次签发、验签（含 logout token 与 ID Token hint）和 JWKS 输出前按租户复核权威密钥环版本（`KeyVersionStore.LoadTenantVersion` 读取含 revoked 的元数据摘要，不依赖 MQ 消息送达）；版本变化时整体替换租户环而不是追加，使轮换后的新 active、吊销/清理掉的旧 key 在下一次操作前收敛。版本或密钥读取失败时 fail-closed 返回错误，不用旧内存密钥继续签发/验签。
- **【已确认 2026-11-30】** 权限收回成功后的新授权使用当前主库权威状态，Token 中版本或 SDK 刷新不能单独保证即时生效；MQ/TTL 仅传播与清理。见 ADR-0004、ADR-0011。

### 16.9 租户运营与配额

- **【推荐默认】** 租户级配额：用户数、应用数、API QPS、短信/邮件条数；超限告警与限流。
- **【推荐默认】** 平台默认配置 → 租户覆盖的继承链；租户数据导出（JSON/CSV）与停用后归档。
- **【远期】** 租户自助开通/降级、平台运营后台（区别于租户管理台）。

### 16.10 可用性与运维

- **【已确定 2026-11-30】** 依赖权威状态/提交的路径无法确认时 503，不以本地缓存和密码正确绕过 MFA/撤销。短信/邮件异步交付，与账号激活是否完成分开。详见 §6.4。
- **【已确定 2026-11-30】** 策略发布同事务维护版本/outbox，各副本以主库权威状态保证收回；品牌等非授权内容可秒级传播。
- **【远期】** 异地多活、单元化；认证服务跨区部署。

### 16.11 体验细节

- **【推荐默认】** 国际化（zh-CN / en-US）、无障碍 WCAG 2.1 AA、错误码规范（人可读 + 机器码）。
- **【推荐默认】** Webhook 签名（HMAC）、指数退避重试、死信队列；`iamctl` 提供 Webhook 调试命令。

---

### 确认结论（汇总 · v0.3）

| # | 议题 | 定稿 |
|---|---|---|
| 1 | 设备会话策略 | 租户设默认与允许范围，**用户可自行配置**；默认 `multi` + 上限 10 |
| 2 | 设备指纹 | 做，但分模块逐步实现：`device_id` M1，指纹采集 + `one_per_device` 后续 |
| 3 | 注册方式 | 管理员创建 + 可选开放注册 |
| 4 | 密码泄露检测 | 做（本地离线库 + 可选 HIBP）；同时做多次错误锁定策略 |
| 5 | 验证码 | M1 自建图形验证码，Provider 化预留阿里云（不首期接入） |
| 6 | 强制 MFA 粒度 | 身份域最低要求 + 用户加强；组织/应用/资源访问可提高，不能降低 |
| 7 | 数据权限 | IAM 提供范围声明 + SDK，业务侧执行过滤 |
| 8 | 权限变更生效 | 新授权判定使用当前主库权威状态；MQ/TTL 不延长已收回权限 |
| 9 | Redis 故障处理 | 所需状态/提交无法确认时 503，通知持久排队；不绕过 MFA/撤销 |

---

## 17. 附录：关键依赖与工具选型

> 选型原则：优先成熟、活跃、协议标准的库；业务代码只依赖本项目接口，替换驱动不改领域逻辑。

| 领域 | 选型 | 说明 |
|---|---|---|
| HTTP 框架 | gin-gonic/gin | 两个 Go 服务共用；路由参数 `:id`，Recovery 中间件 |
| ORM / 迁移 | GORM + 双方言 SQL 迁移 | PostgreSQL 与 MySQL 共用领域模型；迁移按方言分目录 |
| RBAC | apache/casbin | 组织维度、deny 优先、SoD 在快照层组合 |
| JWT/JWK | lestrrat-go/jwx/v3 | 多 key、`kid`、RS256、JWKS |
| OIDC Discovery | zitadel/oidc/v3 | 仅用于客户端 discovery；协议流程自研以支持多租户 |
| 验证码 | mojocn/base64Captcha、wenlng/go-captcha/v2 | 图形与点选行为两种实现 |
| MFA/TOTP | pquerna/otp | RFC 6238 |
| WebAuthn | go-webauthn/webauthn | Passkey 注册/断言 |
| 邮件 | wneessen/go-mail | SMTP 发送 |
| 联邦 | crewjam/saml、go-ldap/ldap/v3、go-cas/cas、x/oauth2 | SAML / LDAP / CAS / OIDC 社交 |
| 支付宝 | smartwalle/alipay/v3 | RSA2 签名/验签 |
| CLI | spf13/cobra | `iamctl` |
| 队列 | RabbitMQ / Kafka / Redis Stream | 由 `MQ_DRIVER` 选择，统一 `Queue` 接口 |
| 部署 | Docker + Helm | 单 Chart，SaaS/私有化两套 values |

---

## 18. 2026-12-09 授权面实施记录

本轮按授权面七批改造计划完成，核心是把「权限点归属」「OAuth 授权面」「资源受众」三件事各自收回到唯一权威源：

| 批次 | 实施结果 |
|---|---|
| D | RBAC 快照按租户串行重载（每租户一把加载锁），权威 `policy_version` 读取与快照命中都在锁外完成，因此同一租户的并发判定不互相排队；判定仍逐次校验版本，撤销即时生效（ADR-0004 不变）。租户快照与组织作用域 Casbin 实例都有上限，未知组织 ID 归一为租户作用域，缓存不随外部输入增长。 |
| A | 管理面权限码由路由显式声明并通过 proto 字段传给 auth-service；不再从路由 id 推导，也不接受 `attrs` 注入授权坐标。 |
| F | 新增 PAR（RFC 9126）、RFC 8414 AS Metadata；OIDC Discovery 与 AS Metadata 共用字段源，issuer 一致；`revoke`/`end_session` 有 per-tenant 路由。 |
| B | 新增 `app_permission_points` 与应用自助端点 `PUT /api/v1/apps/:appID/permission-points`；全量替换、幂等、消失点 deprecated；注册权限点不等于授权。 |
| C | 业务 scope 参与 `Authorize` 判定；授权码与 `client_credentials` 签发都按主体实际 RBAC 权限做交集；`deny` 策略按同一 resource/action 匹配扣除权限码，租户作用域 SoD 命中时不签发业务权限码；业务 scope 只查应用 active 权限点目录。 |
| E | RFC 7662 `POST /oauth2/introspect` 返回顶层 `active` 响应，采用 `client_secret_basic`，无效 token 为 200 `active:false`；集中判定为 `/oauth2/authorize-check`。HTTP 与 gRPC 使用传输无关的 `authz` 模块，显式验证允许的受众且每次请求只验签一次；资源模式始终限制调用方租户与业务 scope，管理模式固定 `iam-admin` 并可读取 Platform Grant。HTTP 直接复用 OAuth client 认证。 |
| G | 新增 `app_verified_domains` 与 RFC 9728 well-known 挑战验证；业务 `resource_audiences` 不再走静态白名单，必须落在已验证域名下；运行时 `resource` 逐码点精确匹配，不匹配返回 `invalid_target`。 |

配套约束见 [ADR-0013](adr/0013-resource-owned-permissions-and-audience-verification.md) 与 [权限点接入契约](contracts/PERMISSION-POINT-CONTRACT.md)。迁移 000036/000037 同时提供 PostgreSQL 与 MySQL 脚本，均在迁移声明中登记。

### 18.1 集中式判定接口的运行时预算（2026-12-09）

> 本预算适用于资源端集中判定调用 `POST /oauth2/authorize-check`（旧称 introspect）；RFC 7662 token 元数据端点是独立的 `POST /oauth2/introspect`。以下为设计预算，不是实测验收；实际 p99、多副本 HA 与故障演练仍属 [TODO.md](TODO.md) P1-B 外部验收项。

**不变量**

1. 决策权唯一在 auth-service：SDK 不做本地策略计算、不缓存 allow、不本地验签，权限收回必须即时生效（ADR-0004）。
2. 三种结果严格分开：`allowed=true/false` 是正常决策（200）；401 是 token/调用方认证失败（带 `details.error_code`）；503/传输失败/超时是“无法取得可信结论”。
3. fail-closed：决策不可得时资源端返回 503，绝不调用 `next`，不把 401/403 当网络故障重试，也不把网络故障降级为 allow。
4. 调用方必须认证：资源服务端使用 `client_secret_basic`，凭证经 `WithResourceServerCredentials(tenantID, clientID, secret)` 注入；被检查 token 只放请求体。
5. 判定作用域只有调用方租户：调用方只能判定自己登记 `resource_audiences` 内的 `resource`（未登记即无范围），被检查 token 的 `tid` 必须等于调用方租户，`Authorize` 请求显式带 `tenant_id` 把判定钉在该租户。任一条不满足返回 403，且不回传 `user_id`/`roles`/`policy_version`——判定作用域不能由请求体或 token 自行声明。

**延迟预算**（单可用区正常路径；跨可用区另加网络预算）

| 阶段 | p99 | p999 | 说明 |
|---|---:|---:|---|
| SDK 本地准备（Bearer 提取、资源模板、JSON 编码） | 1 ms | 3 ms | `Require` 不做策略计算 |
| TCP + TLS 握手（命中连接池时不发生） | 20 ms | 100 ms | 生产必须提供带连接池的 `http.Client` |
| auth-service 端点决策（含限流、调用方认证、策略判定） | 50 ms | 200 ms | 不含排队；排队算可用性失败 |
| 响应读取与反序列化 | 3 ms | 10 ms | 响应体上限 1 MiB |
| **端到端 p99（连接复用）** | **≤ 100 ms** | **≤ 500 ms** | 业务请求的总增量 |
| 客户端硬超时 | **2 s** | **2 s** | `HTTPIntrospector` 默认值；超时即 503 |

容量按 `并发连接数 ≈ 峰值 RPS × p99 延迟（秒）` 估算；例如 2,000 RPS × 0.05 s ≈ 100 个并发决策，按 60% 利用率规划至少 167 个可用连接，再按副本数分摊。

**可用性预算**

| 指标 | 目标 |
|---|---:|
| auth-service 判定接口月度可用性 | ≥ 99.95% |
| 单业务受保护端点可用性上限 | = auth 可用性 × 业务自身可用性；auth 99.95% 时上限为 99.95% |
| 允许的可用性失败 | 传输错误、5xx、客户端超时、限流 429；401/403 不计入 |
| 故障下行为 | `Require` 立即返回 503；业务侧可 bulkhead/熔断，但不能放行 |

`RATE_LIMIT_TOKEN` 默认 60，是 auth-service 的保护阀，不是资源端重试额度；资源端重试必须有界，否则一次 auth 抖动会放大成限流雪崩。

**连接池与超时**

- `NewHTTPIntrospector(baseURL, nil, opts...)` 回退是 `&http.Client{Timeout: 2s}`，有硬超时但没有生产级连接池；生产必须显式提供 transport。
- 参考参数：`MaxIdleConns=200`、`MaxIdleConnsPerHost=100`、`MaxConnsPerHost=200`、`IdleConnTimeout=90s`、`TLSHandshakeTimeout=500ms`、`ResponseHeaderTimeout=800ms`、`ForceAttemptHTTP2=true`，总 `Timeout=2s`。
- `Context` 取消必须沿入站请求传递；`MaxConnsPerHost` 随峰值 RPS 调整；证书轮换走 `TLSClientConfig`，禁止 `InsecureSkipVerify`；调用方凭证走 Basic Auth，不写入 URL 或日志。

**重试与熔断**

- SDK 当前不自动重试。资源端如需重试，只允许在整体 2 s 截止时间内对“传输错误或 503”重试最多 1 次，使用 20–50 ms 抖动；不得重试 401、403、`VALIDATION_ERROR` 或业务 4xx。
- token 过期造成的 401 先走 Normal OAuth 刷新，再重新发起业务请求；不能把 401 当 auth 不可用。
- 熔断器只用于快速失败：打开后直接 503，不允许本地放行；恢复前先发一次低 QPS 探针。

**HA 拓扑（投产前约束）**

1. auth-service 至少 3 副本，跨至少 2 可用区；无状态 HTTP，不要求会话粘滞。
2. PostgreSQL、Redis、MQ 按 HA 部署；Redis 参与限流、撤销与 DPoP replay，Redis 不可用会让判定 503，不能视为可降级依赖。
3. 负载均衡使用最小连接/least-request；健康检查使用 gRPC `health.Check`，HTTP 合成探针尚未实现。
4. 每个副本启动时预热策略快照并订阅 policy hint；就绪前完成预热，避免打到空快照副本。
5. 滚动发布设置 `maxUnavailable=0` 与 PodDisruptionBudget，至少保留一个已完成预热的副本在线。
6. 容量按延迟预算公式计算，并保留一个副本作为 N+1 故障余量。

**验收清单（待外部执行）**

- 正常负载压测：记录 p50/p99/p999、错误率与连接池复用率，验证端到端 p99 ≤ 100 ms。
- 故障演练：逐个杀死 auth 副本、断开 Redis、注入延迟，确认资源端只返回 503，且没有一次请求被放行。
- 超时演练：注入 2 s 以上延迟，确认客户端超时后 `Require` 返回 503 且入站 context 被取消。
- 重试放大：在 auth 限流边界注入 503，确认资源端总重试不超过 1 次。
- 证书与凭证轮换：CA/mTLS/client secret 轮换期间不出现 fail-open，也不因缓存旧决策放行已撤销权限。
- HA 验收：跨可用区关闭一个 auth 副本后，受保护端点可用性仍满足本预算。

---

## 19. 2026-12-09 验证码链路重设计

本节是验证码语义的当前真相源；早期的 `captcha_mode` / `captcha_after` 描述保留在历史章节中，不再代表现行契约。

- **配置契约**：删除互斥 `auth.captcha_mode`，改为两条独立轴 `auth.captcha_image_enabled`（默认关，开 = 每次登录都要求）与 `auth.captcha_behavior_enabled`（默认开，命中风险时要求）。`login.captcha_after` 更名为 `login.behavior_captcha_after`（0–20，默认 3，0 关闭失败次数规则）。公开配置只投影 `captcha_image_enabled`，不再暴露风控阈值。迁移 000038 映射存量字段并递增 `policy_version`。
- **决策归属**：`captcha.Policy.Required(entry, cfg, verdict)` 是「是否挑战、挑战哪种」的唯一 owner；`loginrisk.Assess` 提供 P2 规则信号（失败次数、IP 失败率、标识符 spray、新 IP + 新设备），`loginfacts` 存最近成功登录 IP/UA 摘要。凭据后 step-up 只在密码通过后使用账号历史，避免账号枚举。
- **风险窗口**：IP 失败率与标识符 spray 采用 15 分钟滚动时间窗口（ZSET 按失败时间戳计分），每次只统计最近 15 分钟内的记录；持续的新失败不会延长旧失败记录的寿命，窗口自然滑出后恢复。共享 NAT 下的持续低频失败不会长期累计触发行为验证码。
- **挑战契约**：`GET /api/v1/captcha?kind=image|behavior`；挑战记录固化 `kind` + 行为子类型 + 签发租户（`captcha.Scope`），校验只按记录分派并与请求租户比对，请求体与租户当前配置都不参与「这张挑战是什么、属于谁」的判定；答案按子类型严格解码，未知字段或零值答案一律判负。需要挑战返回 401 `CAPTCHA_REQUIRED`（带 `details.kinds`），答案错误/过期/重放/跨租户/跨子类型返回 400 `CAPTCHA_INVALID`，签发未启用的种类返回 400 `CAPTCHA_KIND_DISABLED`。`Require` 路径下携带的挑战种类不在本次策略要求内时（如登录风险命中要求行为验证码、客户端仍提交图像挑战），该挑战被消费并返回 401 `CAPTCHA_REQUIRED(details.kinds)`，指示客户端切换挑战种类重试；`Check` 的单独校验仍按 `CAPTCHA_INVALID` 处理种类不符。找回密码、注册、重发验证等入口始终要求人机验证，两种验证码都关闭时仍签发图像挑战。
- **滑动素材**：滑动拼图使用 `go-captcha-assets` 的 `imagesv2` 背景与 `tiles` 配套 overlay/shadow/mask，资源内嵌进 auth-service 二进制并在进程内只解码一次，不依赖运行时文件或外网；加载失败拒绝签发，不回退自绘占位图。保持 300×160 画布、水平拖动、挑战字段与答案校验语义。
- **前端编排**：pages-web 不再预判类型；收到 `CAPTCHA_REQUIRED` 才补渲染图像或弹出行为验证，确认后自动重提；失败后换一张。`@iam/sdk-react` 新增 `captcha-required` 状态且不写普通失败文案，并修复点选答案 `points` 丢失。console-web 配置页拆成「图像验证码（每次登录）」与「行为验证码（风险触发）」两组开关，并明示高风险入口不可关闭。

---

## 20. 应用级品牌覆盖 2026-12-10

应用可以按应用维度覆盖登录页外观，但租户品牌仍是不可分割的事实主体。完整契约见 [APP-BRANDING-CONTRACT.md](contracts/APP-BRANDING-CONTRACT.md)，决策理由见 [ADR-0014](adr/0014-app-level-branding-overlay.md)。

- **数据**：迁移 000039 建 `app_brandings`，`(tenant_id, app_id)` 唯一；草稿与已发布内容分列存放。草稿可反复编辑且不影响公开端点；发布才改变外观，发布 `{}` 即撤销应用覆盖、完全回落租户。
- **字段边界**：应用只允许覆盖 `productName` / `logoUrl` / `faviconUrl` / `primaryColor` / `login.copy[locale].headline|desc`。租户事实（`tenantId`、`organizationName`、`copyright`、`locale`）与策略入口（`showRegister`、`showForgotPassword`）永远取租户值，写方向出现即 400。
- **规则归属**：`packages/go/platform/appbranding` 拥有覆盖字段的严格解码与规范化；`packages/go/platform/brandresolve` 是字段级回落的唯一 owner。公开端点、管理端预览与控制台编辑预览共用它；管理端 `resolved` 是草稿预览，公开端点只读已发布内容。
- **公开端点**：路径与响应形状不变，仅新增可选 `client_id` 查询键。未知/停用应用或无已发布覆盖均回落租户品牌；读取失败返回 503，不降级为默认品牌；身份的权威拒绝仍在 `/oauth2/authorize`。
- **管理端**：三条 tenant-scope 路由 `GET/PUT /api/v1/apps/:id/branding`、`POST /api/v1/apps/:id/branding/publish`，使用既有 `app:read` / `app:update`，不新增 seed 权限；归属校验与跨租户隐藏统一走 `db.QueryTenant`。
- **授权边界**：发布不递增 `tenants.policy_version`，不触发 `branding.changed`、不通知 CDN——外观变化不是授权变化。Logo/Favicon 只允许同源路径或合规 HTTPS 公网主机，命中已验证域名时控制台显示标记，但 v1 不强制域名已验证。
- **前端**：sdk-js / pages-web 透传 `client_id`；控制台只渲染 `resolved`，写路径复用控制台写模块；登录页与预览共用 `@iam/ui/branding-view`，不新增第二套 DOM。
