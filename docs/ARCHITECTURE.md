# IAM 平台架构设计（通用用户管理 / 权限管理系统）

> 版本 v0.3 · 定稿 · 2026-11-27 · 目标：一套 IAM 服务多个系统产品，支持 SaaS 与私有化部署

> 2026-11-30 审查补充：当前目标规则见 §5.1.1～§5.1.6、§6.1.1～§6.4 及 [ADR](adr/0001-separate-account-and-organization-membership.md)，分批实施计划见 [归档的 07 计划](archive/2026-11-30/07-IMPLEMENTATION-PLAN.md)。该轮指定批次 A1～G 已于 2026-12-01 全部验收，原始 auth 启动/冷加载断点已修复；本文中早于该轮的“已完成/待完成”表述属于历史记录。公网域名/CA、K8s、gRPC mTLS、Kafka broker、MySQL 业务 profile 与真实外部提供方仍未验收。
>
> **本轮实施记录见 [归档的交接文档](archive/2026-11-30/IMPLEMENTATION-HANDOFF-2026-11-30.md)**（接手步骤、批次范围、证据索引）；已验收接口契约见 [contracts/](contracts/README.md)；远端环境与命令见 [REMOTE-DEV-ENV.md](REMOTE-DEV-ENV.md)。
>
> **关于文中的历史引用**：本文多处出现「详见 `docs/archive/2026-11-29/HANDOFF.md` §4.x」的历史实现过程引用。旧交接已归档，这些引用只用于追溯 11-28～11-29 的实现细节，不代表当前状态；文中“已完成”的验证结论同样属于历史记录。`AUDIT-GAPS.md` 同理，已归档为 [archive/2026-11-29/AUDIT-GAPS.md](archive/2026-11-29/AUDIT-GAPS.md)，且其 P0-1/P1-1 编号与当前轮 P0-01/P1-01 不兼容。模块设计稿已全部归档至 [archive/design/](archive/design/README.md)，仅作历史依据。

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
| `admin-apiserver` | 租户/组织/用户/角色/应用/品牌/审计 CRUD；策略变更后广播失效事件 | 低频，少量副本；**不做资源鉴权判定**，经 gRPC 委托 auth-service |
| `worker` | 审计落库、短信邮件、Webhook、缓存失效广播 | 按队列长度扩 |

不拆独立 user-service：用户域被 auth 与 admin 共用，拆开引入跨服务事务。采用 monorepo 共享 `packages/go/domain`，运行时隔离。

`auth-service` 内部目录：

```
internal/
├── handler/       # HTTP 层：认证端点 + OIDC Provider + 联邦回调 + introspect
├── oidc/          # OIDC 核心：授权码 / PKCE / Refresh / JWKS / TokenClaims
├── federation/    # 外部 IdP 联邦（含社交登录 Provider）
├── usecase/       # login, register, sso, token, mfa, logout
├── policysnapshot/# 策略快照 + MQ 失效 + 版本对账（集中鉴权）
├── grpcserver/    # 权威 gRPC：ValidateToken / Authorize / GetSession 等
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
- `copyright` 固定渲染在页面底部，文案由租户配置，支持多语言；布局位置不可定制。
- 新增字段（如企业统一社会信用代码）走**平台版本升级**，不由租户配置——避免把简单定制变成配置系统负担。

### 4.3 管理台自举

`console-web` 是平台注册的 OIDC 客户端，登录跳转到托管页面。品牌配置的每次改动对管理台和所有产品同时生效，无重复实现。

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

凭据代际与资料乐观锁、角色/组织授权版本分别管理；组织权限变化和姓名头像修改不全局作废登录。状态无法确认时返回 503。局部退出、刷新恢复、统一上下文及 MFA 规则见 §5.1.2～§5.1.5，决策见 [ADR-0005](adr/0005-persistent-credential-generation.md)，实现仍待完成。

### 5.1.2 明确撤销范围（2026-11-30 已确认）

默认退出当前浏览器的登录会话及关联应用凭据，其他设备独立登录保留；退出所有设备或管理员全局下线递增账号凭据代际。Refresh 重放按规则作废相应轮换链及关联访问凭据，单 Token 撤销只作用于明确且获准目标。

会话和 family 使用独立标识及权威有效状态，UserID、client_id、IP 或 User-Agent 不作为范围合并依据。缺失可信当前会话不退化为全局下线，账号、会话、family 和 Token 目标在作废接口中明确表达。SSO Cookie 自然到期与主动退出分别处理，关联作废状态必须覆盖凭据剩余寿命。

决策见 [ADR-0006](adr/0006-explicit-revocation-scopes.md)，当前普通退出和重放仍扩大为用户级作废，需按专题 03 的 N16 改造。范围和刷新恢复规则已确认，业务实现仍待完成。

### 5.1.3 刷新提交与结果回取（2026-11-30 已确认）

使用稳定请求 ID 关联同次刷新，结果回取窗口初始设为 30 秒。确认未提交的可重试故障不消费旧 Token；已提交但响应丢失，原请求可取回同一组凭据，不再次轮换或延长生命周期。不同请求在短暂并发窗口返回冲突，不终止 family；已知结果过期或后继已被消费，明确要求恢复当前状态或重新认证。

回取重检原认证代际、会话和 family 有效性，已撤销凭据不因结果缓存重新交付。先准备再条件提交旧状态、新 Refresh 及结果，提交确认后响应；未知提交结果通过同次记录恢复。请求 ID 是可选协议扩展，普通 OAuth 客户端正常轮换兼容，SDK 同次重试保留 ID 并协调共享状态。

决策见 [ADR-0007](adr/0007-refresh-commit-and-result-recovery.md)，当前分步消费/轮换仍待按专题 03 的 P1-09 改造。统一认证、MFA 和联邦默认规则见 §5.1.4～§5.1.6。

### 5.1.4 统一认证上下文（2026-11-30 已确认）

密码、因子、Passkey 和外部 IdP 入口产生可信认证上下文，统一记录主体、身份所属域、实际方法与时间、已验证因子、凭据代际和事务关联。账号因子可用性、本次验证结果及当前策略要求分别管理，完整签发消费已经完成且仍有效的认证结果。

SSO 复用和有保证要求的资源访问对照当前策略，旧密码保证不因后来启用 MFA 或签名仍有效而自动满足要求；Refresh 和 SSO 续期保持原认证时间及保证。实际补充/重新认证才产生新证据，非 SSO 登录仍可完成本次授权，外部保证只接受已验证且明确信任的映射。

决策见 [ADR-0008](adr/0008-unified-authentication-context.md)。上下文、完成判定、MFA 组合/生命周期及联邦关联均已确定，见 §5.1.5～§5.1.6；签发与页面衔接仍待实施。

### 5.1.5 MFA 组合与恢复（2026-11-30 已确定）

正常 MFA 支持密码+TOTP、密码+有效安全密钥断言，以及本次完成 UV 的独立 Passkey；仅注册认证器不证明本次完成。强制首登在受限绑定内确认认证器，密码+一次性恢复码进入受限恢复，重新绑定后才取得完整凭据。

恢复码保留至少 128 位随机强度，有效至使用、重新生成或相应认证器作废，校验值持久保存；TOTP 密钥加密持久保存，成功时间步原子防重用，同次事务恢复不重复消费。平台域默认强制 MFA，业务域和用户设置不能降低身份域最低要求。

详见 [ADR-0009](adr/0009-mfa-authenticator-and-recovery-lifecycle.md)。现有恢复码截断、TOTP 重用及验证故障缺口分别为 N17～N19，仍待修复。

### 5.1.6 外部身份绑定（按用户授权已选定）

默认关闭按邮箱自动合并和 JIT。绑定使用稳定身份源命名空间及 subject，自助关联需当前账号及外部身份双向确认，管理预置需相应身份映射权限。JIT 明确启用时，新账号不自动加入组织或取得角色，停用/删除身份不因首次关联恢复。

发行者或目录替换不能复用旧主体，邮箱验证状态独立管理，解绑保留可用登录方式。平台身份源由平台权限保护。详见 [ADR-0010](adr/0010-explicit-federated-identity-linking.md)。

### 5.2 注意事项

- 第三方 Cookie 受限：SaaS 下产品应用分布在主域时，SDK 静默续期采用**顶层导航 + prompt=none** 或 Refresh Token，不依赖三方 Cookie。
- SSO Session TTL 默认 12h（可配），Access Token 默认 15min、Refresh Token 默认 7d（轮换 + 重放检测）。后两者由租户策略 `auth_policy.token` 配置：access 300–3600s、refresh 600–2592000s 且 ≥ 2×access；id_token 寿命固定不开放。改配置只影响新签发的凭据，refresh 轮换沿用 family 的绝对到期时间；撤销标记保留期由 `domain.MaxTokenRefreshTTL` 派生，必须覆盖最长 refresh 寿命。

> **当前实现及历史结论修正（2026-11-30）**：RP-Initiated `/oauth2/end_session` 已注册并声明，但 hint/client/会话关联、精确登出回调、state 及撤销范围未闭环，见 N20。授权码兑换已把原 nonce 传入 ID Token，KeyManager.Sign 也已写入 nonce；这一项不再记为源码缺失，仍需标准 RP 实测。Back-Channel Logout 尚缺实现。生产 host-only Cookie、外部 HTTPS 和可信代理配置仍待按专题 06 验证。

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

这里的“全局”仅指当前租户的所有组织及应用。现有 user_orgs 尚无独立成员状态，以上是已确认目标模型，存储、接口和权限实现仍待落地。多组织账号的基础管理边界已确认；未纳入默认视图的字段和可选邀请可在有需求时再定义，独立平台管理模型及受控角色委派见 §6.2.1、§6.2.2。

决策及取舍见 [ADR-0001](adr/0001-separate-account-and-organization-membership.md)，术语见 [GLOSSARY](../GLOSSARY.md)，缺陷和远端验收见[专题 02](archive/2026-11-30/02-AUTHORIZATION-DATA-SCOPE.md)。

### 6.2 Casbin 组织维度

- 模型：`enforce(sub, dom, obj, act)`。
- `dom` 编码：`t:{tenantID}`（租户级）或 `t:{tenantID}/o:{orgID}`（组织级）。
- 角色绑定：`role_bindings(tenant_id, org_id, user_id, role_id, inherit)`；`inherit=true` 时对子组织生效。
- 权限继承：加载策略时按物化路径前缀把父组织角色展开到子组织域（避免运行时复杂 matcher），策略版本变更发 MQ 清缓存。
- 平台超管：`dom = system`，跨租户；租户超管：`dom = t:{id}`。
- 缓存 key：`iam:{tenant}:perm:{sub}:{dom}:{obj}:{act}`，带 policy version。
- **组 → 角色授权（2026-12-05 B3 已落地后端）**：SCIM Group 可通过 `group_role_bindings` 授予租户级角色。`packages/go/platform/groupgrant` 在策略快照加载时把组成员（含嵌套组）展开成 user subject 的标准绑定，`rbac.Enforcer` 与 `role_bindings` 的 tenant/membership 不变式不变；组绑定、组成员与组删除均在同一 `uow.Change` 中递增 `policy_version`。B3 只支持 tenant scope，org-scoped 组绑定另立 ADR（[ADR-0012](adr/0012-group-role-bindings.md)）；console-web 无组管理 UI。
- **OIDC step-up（2026-12-05 B4 已落地）**：`/oauth2/authorize` 支持 `prompt=login` / `max_age` / `acr_values=urn:iam:acr:mfa` / `login_hint` / `id_token_hint`；`acr` claim 只由真实认证方法推导，JAR 与 response_mode 变体仍不支持并在 discovery 显式声明。
- **机器身份（2026-12-05 B3 R-09 已落地）**：登记 `client_credentials` 的 confidential app 即 service account，`apps.service_account_id`（`svc_` 前缀）是机器 subject，不建 users 行、不进 SCIM。`client_secret_basic` 取 access token（无 refresh/ID token），token `actor_type=service`；机器跳过用户凭据/状态检查，但保留租户准入、client 策略与撤销。角色经 `role_bindings.user_id = svc_` 租户级绑定授予，`ValidateToken`/introspect 返回 `actor_type` 与机器 `user_id`。设计见 [service-account-design.md](archive/2026-12-05/service-account-design.md)。

> **现有实现及已确认变更（2026-11-30）**：当前 `packages/go/rbac` 的 Casbin model 是 3 参数（`sub, obj, act`）+ 每组织一个 enforcer 实例；组织继承在 check-time 按物化路径过滤，成员有效性、业务数据范围及委派约束仍需补齐。历史实现以普通角色 code `superadmin` 判断平台身份，该权限来源将按 ADR-0002 改为独立平台管理模型。平台级租户列表能够跨租户，但用户、组织等后续管理请求尚未正确区分身份所属域与目标租户，不能认定跨租户管理链路已完成；见专题 02 的 P0-05、N15。逐元组权限缓存键未实现，`dom` 表示和缓存键仍属于设计意图与现状的差距。

### 6.2.1 独立平台管理模型（2026-11-30 已确认）

平台账号归属受控的平台管理域，平台授权独立于业务租户角色与组织绑定。首个平台管理者由受控初始化建立，后续授予或撤销要求相应平台授权管理权限；业务租户的角色名称和普通管理接口不能产生平台身份。

平台账号凭据、MFA、状态及认证策略、身份源配置由相应平台管理权限保护。登录和认证因子组件可以复用，身份管理边界分别授权。普通租户中已有的同名角色不能自动迁移为平台授权，具体存储及受控迁移另行实施。

跨租户请求分别保留操作者身份所属域、可信主体和目标租户。普通租户主体继续维持租户一致性；已验证平台授权的主体可明确选择获准目标，业务仓储使用该目标，审计同时记录真实平台主体与目标租户。

决策及取舍见 [ADR-0002](adr/0002-independent-platform-administration.md)，现有缺陷与远端验收见[专题 02](archive/2026-11-30/02-AUTHORIZATION-DATA-SCOPE.md)。模型已确认，业务实现仍待完成。

### 6.2.2 受控角色目录委派（2026-11-30 已确认）

业务使用权限与角色委派能力分别管理。租户侧维护角色定义、权限集合、继承关系及角色可下放的授予范围；组织管理员具备相应授予/撤销动作权限时，只能管理其可委派目录中针对已有成员的角色授权，不能修改共享角色定义。

角色与可授予范围成对判断，完整子组织继承范围不得超过该角色的目录约束，不得用多个角色交叉拼接范围，也不能通过空组织、租户角色或普通角色继承产生平台能力。来源成员生命周期继续决定组织授权是否生效。

给本人和给他人授予采用同样的动作权限、目录、成员及完整范围校验，不增加额外审批；本人目标不免除限制，也不能借授予改变可委派目录或共享角色定义。

决策及取舍见 [ADR-0003](adr/0003-controlled-role-delegation.md)，绑定、角色和目录变更的实现与验收见[专题 02](archive/2026-11-30/02-AUTHORIZATION-DATA-SCOPE.md)。目录、给本人授予及即时收回规则已确认，业务实现仍待完成。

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

同事务 outbox、worker relay、幂等消费、临时提示队列及审计链头事务已选定，见 [ADR-0011](adr/0011-transactional-events-and-authoritative-policy.md)。MQ 用于传播及任务交付，不承担即时收回的唯一真相；哈希链的可信检查点保证单独说明。实现和故障验收仍待完成。

- auth-service 的 `internal/policysnapshot` 和 `rbac.Enforcer` 已集中处理策略，快照使用 30 秒 TTL 和 `policy.changed` 失效。全局用户状态有 DB 直读，但角色读取未消费成员生命周期，平台身份仍按普通角色名称判定；见专题 02 的 N13、P0-05。
- admin-apiserver 单跳调用 gRPC `Authorize`，响应决策下传本次请求。可信目标解析、组织仓储过滤、成员字段响应及平台目标租户尚未打通；见专题 02 的 P0-02/P0-03、N14/N15。
- 角色写端点已经存在，但领域数据、版本递增和广播当前是分步操作，失败可能留下数据已变、版本或消息不完整的状态；见[专题 05](archive/2026-11-30/05-AUDIT-MQ-CONSISTENCY.md)。
- MQ 默认同 group 的 auth 实例会竞争消费，不等于每个独立快照都收到失效。仅靠现有 TTL 和广播不能证明新的即时收回规则；多副本及消息丢失测试待完成。
- admin 发布的 user 事件尚未形成完整消费链路；管理端对授权状态不可用还会误报 401。事件接线及 503/401 语义仍需修复，不能把局部装配或模块测试记为完整链路验收。

### 6.4 Session 存储决策（已确认：Redis）

Session / SSO Session / Refresh Token / auth code、验证码、限流计数器、密码错误锁定全部存 **Redis**，不放进程内存（**2026-11-29 已兑现**：生产 OIDC 不再装配内存 code/refresh store，全切 `onetime.Credential` + `RedisBackend`，并有源码级装配断言守护；见 HANDOFF §4.21）：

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

`internal/protocol/` 预留 `saml/` `cas/` `ldap/` 目录与接口定义，后续接入不改 usecase 层。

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
| `sessions` / `sso_sessions` / `refresh_tokens` / `auth_codes` | tenant_id, user_id, hash, expires_at |
| `audit_logs` | tenant_id, actor, action, target, ip, created_at |
| `webhooks` | tenant_id, url, events, secret |

所有租户表带 `tenant_id` 与复合索引 `(tenant_id, ...)`；迁移用 Goose/Atlas，与代码同仓。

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
| `@iam/sdk-js` | OIDC PKCE、Token 存储/刷新、`prompt=none` 静默登录、租户发现 |
| `@iam/sdk-react` | `<IamProvider>`、`useAuth()`、路由守卫；`AuthTransaction` 提交事务深模块（`submit(intent)` 三态，含 needs_mfa 分支，2026-11-29 落地，见 HANDOFF §4.22；needs_mfa 后端协议待定稿） |
| `@iam/ui` | 自研品牌视图（`BrandingView` / `LoginFormView` / `Card`）与主题变量，托管页与管理台预览共用 |
| `iam-sdk-go` | 集中鉴权 gRPC/HTTP 客户端、标准 net/http 资源端中间件、tenant/org context |
| `iamctl` | 租户初始化、client 注册、品牌配置 pull/push、migrate、secret rotate |

`iamctl` 支持配置即代码：租户把品牌配置纳入自己仓库，GitOps 管理。

> **实现偏离（2026-11-29 全局审查与修复，详见 [AUDIT-GAPS.md](archive/2026-11-29/AUDIT-GAPS.md) P0-2 / P1-6；2026-12-05 更新）**：上表是目标能力清单。Go SDK 已补 `Authorizer`（gRPC `Authorize`/`ValidateToken`，可选 mTLS）与 `examples/sdk-authorize` 示例，§3 在**服务端 app** 层已贯通。2026-12-05 补 `HTTPIntrospector`（调 `/api/v1/introspect`）与标准 `net/http` 中间件 `Require`：取 Bearer → 委托决策 → fail-closed（401/403/503），允许时把 `Decision` 注入 context；gRPC Authorizer 也实现同一 `Decider` seam。**不做本地 JWKS 验签**：本地验签会造成策略快照分叉、权限收回延迟，与 ADR-0004 冲突。JS SDK 的 `introspect()` 已封装同一 HTTP 端点，浏览器层由该端点承接。跨模块集成测试在 `apps/auth-service/internal/handler/sdk_introspect_integration_test.go`，用真实 handler + 真实决策器验证 wire 与三种拒绝语义。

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

```
iam/
├── apps/
│   ├── auth-service/        # Go 认证服务（热路径）
│   ├── admin-apiserver/     # Go 管理 API
│   ├── worker/              # Go 异步消费者
│   ├── console-web/         # React 管理台（不定制）
│   └── pages-web/           # React 托管通用页面（品牌白标、响应式）
├── packages/
│   ├── go/
│   │   ├── domain/          # 租户/组织/用户/权限领域模型
│   │   ├── platform/        # db/cache/mq 抽象与实现
│   │   ├── rbac/            # Casbin 封装（组织维度）
│   │   ├── notify/          # SMS/Email Provider（阿里云等）
│   │   └── sdk/             # Go SDK
│   ├── sdk-js/  sdk-react/  ui/  cli/
├── api/                     # OpenAPI 规范
├── migrations/              # Goose/Atlas 迁移
├── configs/                 # saas/private profile、docker-compose、Helm
└── docs/                    # 本文档及后续 ADR
```

---

## 14. 演进路线

| 阶段 | 范围 |
|---|---|
| M1 | 租户+组织模型、OIDC/账密、托管通用页面（品牌白标）、SSO 静默认证与单点登出、用户/角色/应用/品牌管理、Postgres+Redis、阿里云通知、Go/JS SDK、iamctl |
| M2 | MFA、审计中心、Webhook、RabbitMQ 抽象、组织树权限继承完善、私有化 Helm 包 |
| M3 | 全部完成：SAML/CAS/LDAP/社交 IdP + 标准 SCIM 2.0、WebAuthn、Kafka/Redis 队列适配、MySQL 适配 |
| M4 | 细粒度 ABAC、运营分析基础、企业定制基础、多区域地域亲和 **已完成**（2026-11-28）；跨区复制/流量调度/故障切换属部署拓扑，待云厂商方案确定 |

---

## 15. 下一步

2026-11-30 审查轮指定的 A1～G 批次已于 2026-12-01 全部验收：租户 context 启动/冷加载、共同持久模型、真实认证与凭据代际、数据范围与委派、标准协议与登出、可靠事件与审计、外部 HTTPS profile 均已落地，证据与契约见 [archive/2026-11-30/](archive/2026-11-30/README.md) 与 [contracts/](contracts/README.md)。

后续扩展不属于上述验收范围，需建立独立验收记录：公网域名与 CA、K8s 集群部署、gRPC mTLS、真实 Kafka broker、MySQL 业务 profile、真实外部 IdP/邮件/短信、多副本 HA。扩展前先固定受维护镜像摘要与证书/密钥流程，再按 [归档的 06 部署验收](archive/2026-11-30/06-DEPLOYMENT-ACCEPTANCE.md) 重跑主链路与故障矩阵。

### 15.1 管理端策略、账号恢复与锁定状态（2026-12-04）

本轮完成 TODO 的下一轮代码项；以下结果来自本地自动化验证，尚未部署到测试环境。

- **租户密码策略（原 3.1）**：管理端 Create、ChangePassword、ResetPassword 与 SCIM Replace 共用当前目标租户的权威策略读取；移除固定策略注入接口。租户要求 12 位时 8 位密码被拒，读取失败或配置不可确认返回 503，不改动凭据。策略读取通过 TenantConfigReader 注入，生产使用 TenantService。
- **策略更新语义（原 3.3）**：两条配置 PUT 路由明确全量替换。请求 adapter 按领域 JSON 契约检查必填字段及 null，省略 captcha_after 或布尔保护字段返回 400；显式 0/false 仍可关闭。字段存在性不进入领域模型；console 全量提交通过浏览器验收。
- **管理员恢复兜底（原 1.3）**：新增 POST /api/v1/users/{id}/email-verification/resend（成功入队返回 202）与 POST /api/v1/users/{id}/email-verification/confirm（请求含当前邮箱）。沿用路由鉴权和租户隔离；现有 console:admin 的 /api/v1/* 权限覆盖新增路由，无需平行权限体系。重发经内部 SendEmailVerification RPC 复用 accountrecovery、令牌存储和 outbox；通知无法入队或审计失败不能报告成功。人工确认经 UserAccount 写入，审计 action 为 account.email_verified_by_admin；邮箱变更后旧确认被拒，重复确认幂等，不修改无关联邦或手机号验证事实。
- **登录发信一致性（原第 2 项）**：OIDC 生产装配注入 recovery。主登录与 SSO 登录已共用邮箱拦截，本轮补齐相同发信行为；未验证时两者均返回 EMAIL_VERIFICATION_REQUIRED，不交付 Cookie 或授权事务。修正验证邮件将分钟误标为小时的文案，默认显示 24 小时。
- **真实锁定状态与解锁（原 3.2）**：新增内部批量 GetUserLockouts RPC，管理端用户/组织成员列表与详情读取 auth-service 的用户及邮箱/手机号/用户名锁，读取失败返回 503。修正 ClearLockout 的用户查询缺少租户上下文及仅清用户 key 的故障降级，用户标识读取失败时拒绝假成功。console 展示锁定时间与邮箱验证状态，提供解锁、重发、人工确认操作；写成功后重新读取，失败保留状态。管理字段在管理投影中显式暴露，domain.User 的公开 JSON 不扩展。
- **验收（原第 4 项）**：admin-apiserver、auth-service、worker、proto 与管理契约测试通过；console typecheck/build、89 条单测及 33 条 Chrome e2e 通过（含策略选择器，以及恢复/解锁成功与失败路径）。Go 测试覆盖策略旁路、503、权限拒绝、目标租户/操作者、审计及完整标识解锁。

部署时同步更新 auth-service 与 admin-apiserver 的 gRPC 契约。仅有本地 mock/内存验证的外部依赖不视为实际验收；实际邮件收件、DNS 验证、退信与配额告警仍按 [邮件验收清单](email-delivery-acceptance.md) 执行，目前缺少验收邮箱，保留在 [TODO](TODO.md)。

### 15.2 P2 恢复前置修正（2026-12-04）

完成 [P2 评审](archive/2026-12-04/P2-REVIEW-AND-PLAN.md) §0 的前置差距修正，对应 TODO 的「前置」项。仍属本地自动化验证，未部署。

- **三级限流**：路由 IP 层改为 `recovery_ip`（5 次/15 分钟）；恢复模块内新增 `recovery_identifier`（3 次/15 分钟）与 `recovery_tenant`（60 次/15 分钟），生产统一由 `ratelimit.Limiter.Allow` 支撑。identifier 在模块内归一化（trim + 小写 + 去空格），避免变形绕过；限流器未注入或 Redis 故障一律 503，不降级放行。
- **防枚举与 decoy**：不存在、停用、无已验证邮箱以及不可重发的账号都写一枚 1 分钟 TTL 的 decoy 令牌（合成用户 ID 由租户与 identifier 摘要派生），不发布通知；权威用户存储故障上抛 503，公开响应对可恢复/不可恢复账号保持一致。耗时覆盖超过 150ms 下限的场景不再额外填充。
- **审计语义**：`account.recovery_requested` / `account.verification_requested` 记 `accepted`（请求已受理），投递结果单独由 `account.recovery_delivery` / `account.verification_sent` 记 `success`/`failure`。投递失败仍不向客户端暴露账号状态，审计不再出现虚假的发送成功。管理员 `SendVerification` 的显式失败路径保持 503。
- **验证**：`go test ./apps/auth-service/...` 全绿；新增测试覆盖两级限流独立触发与故障拒绝、decoy 写入与 TTL、归一化、投递失败审计、超过等待下限的耗时一致性及限流 scope 契约。管理员路径与通知 worker 未改协议。

### 15.3 邮件模板、i18n 与品牌（2026-12-04）

完成 [P2 评审](archive/2026-12-04/P2-REVIEW-AND-PLAN.md) §1 的批次 1，对应 TODO 的 1.1，仍为本地自动化验证。

- **渲染深模块**：`platform/mail.Renderer` 只接收模板标识、语言、品牌与领域变量，返回主题和正文；HTML 固定在模板资源里，`SMTPMailer.RegisterTemplate` 与 accountrecovery 中的硬编码中文 HTML 同时删除。渲染器无租户状态，中英文分别覆盖重置、验证和改密通知；过期时间从实际令牌 TTL 生成，缺失或非正数会导致渲染失败而不是写入错误文案。
- **通知契约**：`Notification` 新增 `Subject`；`Delivery.Send` 用它作为邮件主题，`Template` 回归模板标识/短信模板码语义，邮件缺少主题属本地校验错误。worker 消费的 payload 与管理员 `SendVerification` 已同步该字段。
- **品牌与语言**：`platform/tenantbranding` 是已发布品牌的唯一读取点（公开端点、邮件与管理端共用），只读 `published_at IS NOT NULL` 的已发布列；无已发布版本返回默认值，DB 故障或已发布配置损坏返回显式错误（公开端点 503、邮件取消投递），不再静默用默认品牌冒充租户事实。默认值与 wire 形状由该 module 单一声明，四个品牌字面量只在 `platform/mail.DefaultBrand` 出现。语言优先级明确为「用户偏好语言 → 用户 Locale → 租户已发布 locale → 默认 zh」。品牌文字由 `html/template` 转义，品牌色只接受 `#RRGGBB`，否则回落默认色；渲染器不跨租户持有状态。
- **审计语义**：请求受理仍记 `accepted`，渲染/投递成功与失败分别记 `success`/`failure`；渲染失败不发布通知，也不向客户端暴露账号状态。改密通知统一走渲染器，异步/直发两种装配都使用同一主题。
- **验证**：`go test ./apps/auth-service/...`、mail/notify/worker consumer 测试全绿；新增用例覆盖双语正文/主题、品牌转义与颜色约束、租户语言回退、用户偏好覆盖、已发布品牌读取（草稿不泄漏）、渲染失败审计及 worker 载荷中的 Subject。真实 SMTP/broker 与邮件可达性仍按 P1 1.5 单独验收。

### 15.4 租户页面链接契约（2026-12-04）

完成 [P2 评审](archive/2026-12-04/P2-REVIEW-AND-PLAN.md) §2 的批次 2，对应 TODO 的 1.2，仍为本地自动化验证。

- **契约决策**：页面根地址只有部署级一个来源 `PAGES_BASE_URL`；console `/config.json` 的 `loginBase` 在 Helm 中改为读取同一 `pagesBaseURL`，ECS 早已使用同一 `$PAGES_URL`。不把 `Tenant.Domain` 猜作页面域名，也不提供租户级覆盖；配置缺失或非法时启动/请求 fail-closed，不回退到猜测域名。
- **共享规则**：`platform/pagelinks` 与 `console-web/src/page-links.ts` 共用 `testdata/cases.json`。两者都拒绝非 http(s)、URL 内凭据、`*.example.*`、`.test`、`.internal`、`.local`、私网/回环地址；`localhost` / `127.0.0.1` 作为显式本地开发覆盖保留。链接保留 base 的路径前缀，清除原 query/hash，只注入 `tenant_id` 与（有令牌时）`token`，不携带 `api_base`/`issuer`。
- **接线**：auth-service 的重置/验证链接改由 `pagelinks.Resolve` 生成，启动配置用 `ValidateBase` 提前拒绝占位值；console 登录页预览复用同一前端函数。管理员 `SendVerification` 的链接同步走共享契约。
- **验证**：Go 契约用例与 console 单测读取同一 JSON 用例集并全绿；`make test`、`make check-deploy-contract` 与 console 92 条单测通过。真实部署域名仍需在 P1 1.5 的邮件收件验收中验证链接可点击。

### 15.5 找回验证码（2026-12-04）

完成 [P2 评审](archive/2026-12-04/P2-REVIEW-AND-PLAN.md) §3 的批次 3，对应 TODO 的 1.4，仍为本地自动化验证。

> **历史注记（2026-12-09）**：本节及 §15.9 的 `Auth.CaptchaMode` / `captcha_mode` / `?mode=` 语义已被 §19 的双轴配置取代，以下仅作历史记录。

- **服务端**：新增 `captcha.Gate` 作为 image/behavior 的统一校验 seam，隐藏单次消费、坐标校验与存储故障分类。`RequestReset` 在 admit 与三级限流之后、账号查询之前调用它，验证码模式只取租户 `Auth.CaptchaMode`，请求体里的 `captcha_mode` 不参与决策。缺失/错误/过期/重放是账号无关的 400，存储异常或未装配 gate 是 503。
- **防枚举**：验证码检查仍位于恢复模块的 `uniform` 骨架内；正确与错误答案的公开响应、错误码/文案对存在与不存在账号一致，服务端测试断言失败路径不会写令牌或发信。
- **客户端**：sdk-js `forgotPassword` 接收 `{identifier, captcha?}`；sdk-react 的 `AuthIntent`/`AuthOperations` 透传同一答案；pages-web 找回页按 `config.auth.captcha_mode` 渲染验证码，提交失败后递增刷新键换一张未被消费的挑战。
- **验证**：`make test` 全绿；captcha gate、恢复模块与 handler 新增用例覆盖两种模式、正确/缺失/错误/过期/重放、存储故障、租户模式来源、失败路径的响应一致性与零令牌写入；sdk-js 28、sdk-react 47、pages-web 23、console 92 条单测及四个包的 `tsc --noEmit` 通过。浏览器 e2e 与真实邮件收件仍按既有验收清单单独执行。

### 15.6 高级 JSON 编辑与旧 demo 清理（2026-12-04）

完成 [P2 评审](archive/2026-12-04/P2-REVIEW-AND-PLAN.md) §4 的批次 4，对应 TODO 的 3.4 + 3.7，仍为本地自动化验证。

- **高级声明**：`tenant-policy.PolicyDraft` 增加 `advanced`，以原始 JSON 文本保存 `features` / `custom_claims`；保存前拒绝非对象、数组/null、错误值类型、空/超长键与保留声明名，未编辑或留空时原样保留服务端基准。`password_grant` 只显示预留说明，不开放开关；服务端 `Validate()` 仍是最终权威。保存失败继续保留草稿和加载基准。
- **旧 demo 清理**：删除 `ConsoleData.policies`、`Policies` 接口、空数据与 fixtures 中的 demo 对象；`DATA_COLLECTIONS` 保留 `"policies"` 路由键并归入 live 来源，真实策略页只消费 `TenantConfig`。`policies.adminHint` 中英文改为与 P1 一致的「管理端读写目标租户权威策略」。
- **验证**：console 93 条单测与 `tsc --noEmit` 通过，新增高级 JSON 模块的非法输入/未编辑保留/服务端权威用例；Playwright 规格新增高级 JSON 往返与非法输入拦截用例，`playwright test --list` 解析 35 条通过，但本机依赖故障下未实际运行浏览器 e2e。
- **剩余验收项**：浏览器 e2e 需在有完整前端依赖的环境执行；服务端规则变更仍由 domain 测试守护，本批没有放宽任何服务端校验。

### 15.7 应用级 OIDC 策略编辑（2026-12-04）

完成 [P2 评审](archive/2026-12-04/P2-REVIEW-AND-PLAN.md) §5 的批次 5，对应 TODO 的 3.5a，仍为本地自动化验证。

- **读模型与写负载**：`AppItem` 补齐 scopes、audiences、重定向/登出回调、grant types、token endpoint auth、allowed origins 等字段，`api.appView` 兼容后端 jsonb 字符串或数组。`app-policy.ts` 把 wire 列表投影成可编辑文本，并在保存前按服务端白名单校验；PATCH 只输出后端允许的字段，未编辑值从读模型原样带出。
- **写意图与凭据边界**：沿用生成契约的 `APP_TOGGLE` 更新意图（同一 PATCH 端点不允许声明两个 intent），新增 `saveApp` action 透传策略 patch；保存失败保留草稿并显示服务端错误。客户端类型与 token endpoint auth 在编辑弹窗只读，PATCH 不含 `client_type`/`client_secret`；创建 confidential 的一次性 secret 展示保持不变，类型切换的交付缺口未开放。
- **验证**：`make test`、`make check-deploy-contract` 全绿；console 97 条单测与 `tsc --noEmit` 通过，新增 app-policy 往返/白名单/本地回环用例及 saveApp 写意图用例。Playwright 规格新增 2 条应用策略用例，`playwright test --list` 解析 37 条通过，但本机未实际执行浏览器 e2e。
- **剩余验收项**：secret 轮换与 public→confidential 类型切换仍需独立的一次性交付流程；浏览器 e2e 需完整前端依赖环境补跑。

### 15.8 ABAC 条件校验与管理页（2026-12-04）

完成 [P2 评审](archive/2026-12-04/P2-REVIEW-AND-PLAN.md) §6 的批次 6，对应 TODO 的 3.5b，P2 评审轮全部实施完毕；仍为本地自动化验证。

- **服务端校验**：`rbac.ValidateCondition` 与 evaluator 共用规则：组合节点（all/any/not）必须是非空对象数组/对象且不可混用叶子字段；叶子必须有 attr、支持的操作符与值，`in/not_in` 必须是数组，`pr` 不需要值；未知字段、空组合与不支持的操作符在保存前返回 400。`decodeCondition` 也复用该校验，`ConditionJSON` 的 `{}` 归一化为空条件并明确表示对该资源/动作全量生效。
- **管理页与写意图**：新增独立 ABAC 导航页，支持列表、创建、JSON 条件编辑、更新、启停与删除；新增 `ABAC_CREATE/ABAC_SAVE/ABAC_DELETE` 生成契约意图，复用现有 `PUT`/`DELETE` 路由。客户端只做基础 JSON/字段校验，服务端 `ValidateAppPolicy` 之外的 `rbac.ValidateCondition` 是条件语义权威；保存失败保留草稿，不显示成功。
- **鉴权语义**：既有 `checkWithSnapshot` 已按 deny 优先、租户/资源/动作过滤、优先级排序执行，写路径经 UoW 递增 `policy_version` 触发快照失效；本批没有改变 evaluator 的判定顺序，只把条件错误提前到保存阶段。
- **验证**：`make test`、`make check-deploy-contract` 全绿；新增 Go 用例覆盖合法/非法条件树与保存前拒绝，console 99 条单测与 `tsc --noEmit` 通过，新增 ABAC 草稿往返、写意图与页面 e2e 用例；`playwright test --list` 解析 39 条通过，但本机未实际运行浏览器 e2e。

### 15.9 验证码四路径统一与 wire 契约收口（2026-12-04）

第 9 轮架构深化会话 2（C1）。§15.5 只统一了找回路径；本次把签发与校验全部收进同一个 module。

- **Interface**：`captcha.Gate` 只有两个操作——`Issue(ctx, *tenantadmission.Admission)` 与 `Check(ctx, *tenantadmission.Admission, Input)`。调用方交出已准入上下文，不再交 mode；`Input` 不含 mode，请求体 `captcha_mode` 仅作传输。mode 的唯一读取点是 `Gate.authoritativeMode`，`adm == nil` / 未装配实例都是 503，不猜默认 mode。
- **路径合并**：`/api/v1/auth/captcha`（PNG + `X-Captcha-ID` 头）与旧的标准库 PNG 生成器整体删除；唯一签发端点 `GET /api/v1/captcha` 同时要求租户准入与 `captcha` 限流，`?mode=` 不再有覆盖语义。`POST /api/v1/captcha/verify` 仍保留但同样经准入 + 限流，并按权威 mode 校验。
- **校验路径**：`AuthUsecase.Login`（同时覆盖 `/auth/login` 与 `/sso/login`）与 `accountrecovery.RequestReset` 都调用同一个 Gate；缺失/错误/过期/重放统一 400 `VALIDATION`，存储故障或未装配为 503。租户配 behavior 时，body `captcha_mode=image` + 文本答案不能把校验降级成 image。
- **装配**：`authapp.Build` 构造一个 `captchaGate` 供登录、找回与验证码路由共用；image/behavior 两个生成器退为 module 内部实现，不再是调用方接口。
- **客户端**：sdk-js 的 `forgotPassword` 补齐 `captcha_mode`，与 `login`/`ssoLogin` 三条 wire 映射一致。
- **验证口径**：Go 全量与前端 5 包 typecheck/test 通过；真实 Redis 限流计数、浏览器 e2e 与真实邮件仍按既有验收清单单独执行。

### 15.10 第 9 轮架构深化：13 个会话全部关闭（2026-12-04～05）

[归档交接](archive/2026-12-04/01-HANDOFF.md) 的 10 个候选 + 11 项附带发现已全部实施，逐会话六段记录留在归档；本节只记现状。全部改动均为本地自动化验证，未部署。

- **托管链接与错误文案**：`console-web/src/login-page-url.ts` 是托管登录链接与失败 code 的唯一 owner（§15.4 的规则收口），`api_base` / `issuer` 退出 URL 契约；`pages-web` 的认证地址只来自 `/config.json` 或 `VITE_IAM_*`。`packages/sdk-js/src/error-code.ts` 声明错误码语义分类，TokenSession 的刷新判据改为「已登记看语义、未知看 HTTP 401」；`auth-failure.ts` 是未认证 UI 文案的唯一投影，`AuthFailure` 从 `{code,message}` 变为 `{code,key}`，7 个入口不再渲染服务端原文。`AuthFailure.key` 在渲染期翻译。
- **构造期完整性与权威读取**：`UserServiceDeps` / `UserAccountDeps` / `usecase.New(Deps)` / `handler.RouterDeps` 收口模块依赖注入用的 `Set*` 与可选 `With*`，缺失 adapter 在构造期失败；测试 stub 的状态 setter（`StubAdmission.SetAdmitted` 等）、请求级策略 setter（`Surface.SetSecureCookiePolicy`）与领域动作（`SetStatus` / `SetOrgs`）不属于依赖注入，不在清理范围。后续收口见 §15.14。admin 主程序按 `MQ_DRIVER` 装配必需 `Queue`，账号事件不再静默丢失。`platform/tenantbranding` 是已发布品牌的唯一 reader，公开端点、邮件与管理端共用；草稿对 pages-web 不可见，DB 故障返回显式错误。策略列的可变集合与 `Policy` 标志由 `packages/go/domain/tenant_columns.go` 单一声明，UoW 版本判据与写列集合全部派生；管理面严格 JSON 错误统一为 `response.Invalid`（VALIDATION_ERROR + `details`）。
- **领域规则单点化**：`lockout.Service` 拥有退避与错误语义，Redis Lua 只做字段搬运与 token CAS；`accountrecovery/eligibility.go` 的 `eligible(user, requirement)` 是恢复资格唯一判据，四种要求等级由入口声明；`challenge-normalizer.ts` 直接产出页面消费的 `MfaChallenge`，删除 `ChallengeOrVoid` 与状态机内的二次推导和从未被读的 `recovery` 意图。所有调用点与测试跨同一 seam。
- **统一认证完成模块**：`authcompletion` 拥有权威账号复读、原证据有效性、当前策略及受限转换；密码、Passkey、MFA、联邦 adapter 只提供真实证据。MFA 固化验证/交付/清理顺序保持，未完成的 step-up 不签发。ADR-0009 仍只认可本地密码加持有因子或本次 UV Passkey，联邦/UP 需要本地重新认证时不创建无法完成的 OTP 事务；继续地址保留在错误 details。新 JIT 账号不生成用户未知的本地密码。当前契约见 [C2 §6](contracts/C2-AUTH-CONTRACT.md#6-统一认证完成模块)。
- **前端读深模块**：`console-read.ts` 拥有可订阅的完整快照、依赖排序、角色投影、部分失败与来源，以及定向重试、写失效和取消；React 通过 `useSyncExternalStore` 订阅，在连接/退出时启动或清理生命周期。重叠请求接续未完成集合，迟到结果不发布；加载注册表按独立租约释放，不能清掉其他读取/草稿的加载状态。`draft-collection.ts` 拥有「基准 + 草稿 + 单写意图」的完整生命周期，四个 hook 退成领域声明，来源 / 错误 / 重试共用 `origins.ts` seam。`admincontract` 是写意图与路由绑定的唯一 owner，`INTENTS[].routeID` / `routeIDs` 由生成器派生；角色权限集合通过 `PUT /api/v1/roles/:id/permissions` 一次提交基准与目标，服务端拥有权威差集、冲突检查、授权复核及数据/策略版本/outbox 同事务；页面遇到冲突刷新基准并保留草稿。`WriteResult` 只保留实际被消费的字段，登录检查收进最小 `isConnected` seam。
- **样式与审计**：`packages/ui/src/view-classes.ts` 是语义样式类名唯一声明，托管页全部改用 `@iam/ui/card-view` 语义原语，主入口保持纯 TS。审计事件的 `event` 为稳定 code，`audit-time.ts` 拥有 code→i18n key 与过滤谓词；analytics 摘要作为 `ConsoleData.overview` 独立呈现，后端尚无事件列表端点时 `data.audit` 显式为空，不用趋势伪造主体 / 类型 / IP。

- **验证口径**：`go test` 两侧服务全绿、`go vet` 干净；`pnpm -r typecheck` 5 包全绿；`pnpm -r test` 最终 5 包全绿（ui 12 / sdk-js 38 / sdk-react 56 / pages-web 22 / console-web 121）；`git diff --check` 干净。全量 Go 仅剩 4 个既有生成物漂移基线失败（migcontract 1 + deploycontract 3），非本轮引入。
- **剩余验收**：真实 Redis / SMTP / broker、邮件实际到达、DNS/TLS、多实例 token CAS 与浏览器 e2e 均不能由本地测试替代，继续保留在 [TODO.md](TODO.md) P1；页面 e2e 本机 78 通过 / 14 失败为既有依赖基线。真实审计事件列表端点落地后，wire adapter 必须产出有主体 / IP / instant 的 `AuditEvent`，不得复用已删除的合成路径。

### 15.11 Go SDK 资源端鉴权客户端与中间件（2026-12-05）

候选能力「原 P2 2.1」关闭；从 TODO 候选移出。已完成项均为本地自动化验证，未部署。

> **历史注记（2026-12-09）**：本节描述的旧 `POST /api/v1/introspect` 与 JS SDK `introspect()` 已删除；现行资源端判定接口为 `POST /oauth2/authorize-check`，RFC 7662 token 元数据端点为 `POST /oauth2/introspect`。运行时预算见 §18.1。

- **Interface**：`sdk.Decider`（`Decide(ctx, IntrospectInput) (Decision, error)`）是资源端中间件唯一依赖的决策 seam；`HTTPIntrospector`（HTTP）与 `Authorizer`（gRPC 薄适配）都实现它，调用方跨同一接口。中间件 `Require` 只取 Bearer、委托决策、注入 `Decision` 到 context，`DecisionFromContext` 取回；不本地验签、不缓存策略，避免权限收回分叉（ADR-0004）。
- **Wire**：`HTTPIntrospector` 调 `POST /oauth2/authorize-check`（旧 `/api/v1/introspect` 已删除），请求体只有 token/resource/action/org_id/attrs，无 user_id；身份从响应解析。服务端 200 `allowed` 是正常决策，401 携带 `details.error_code`（如 TOKEN_EXPIRED）映射为 `Decision.ErrorCode`，503/传输失败返回 error。
- **Fail-closed**：`Require` 把缺 Bearer/认证失败→401（带 `WWW-Authenticate`）、策略拒绝→403、决策不可得→503，且绝不调用 next。资源模板默认取 Go 1.22 `r.Pattern`（`GET /r/{id}` → `/r/:id`），不从 URL 猜；ABAC 环境属性由 `DefaultAttrs` 给 `request.path` / `env.remote_ip`。
- **验证口径**：`go test ./packages/go/sdk/...` 全绿、`go vet` 干净；跨模块集成测试 `apps/auth-service/internal/handler/sdk_introspect_integration_test.go` 用真实 introspect handler + 真实决策器覆盖允许/403/503 三条路径。
- **可用性预算**：见 §18.1；p99 ≤ 100 ms、月度可用性 ≥ 99.95%、2 s 硬超时、生产 transport/连接池、有界重试与 HA 拓扑。多副本 HA 与实测仍为 TODO P1-B。
- **明确不做**：本地 JWKS 验签不在 SDK 范围（策略快照分叉、即时收回冲突）；设备页、配额与审批流等候选仍按 TODO 逐项等需求输入。密码历史与 Argon2id 已在 B6 落地，见 §16.3。

### 15.12 原「待核实」4 项关闭（2026-12-05）

对照 ADR、代码与 A1～G 真库验收证据逐项核实，均无剩余代码缺口；外部依赖类验收并入 [TODO.md](TODO.md) P1。

- **P2 2.2 introspect/CORS/限流/JS SDK**：`oidc_handler.go` 注册了限流后的 `/api/v1/introspect`（token 桶），auth/admin Build 都接 `httpmiddleware.CORS`（白名单来自 env），`sdk-js` 的 `IAMClient.introspect()` 已封装并导出 `IntrospectDecision`。React SDK 消费认证流程，不承载资源端鉴权；Go 资源端由 §15.11 覆盖。
- **P2 2.4 成员/数据范围/委派/平台管理**：`membership` 的事务内范围复核、`ActiveMembership`/`EffectiveBindings`，`platformauth` 的独立平台授权（不读角色 code）均在。D1 证据（成员范围、字段投影、可信目标）与 D2 证据（受控目录、grant/revoke、建号与分配分离）均有 PG/MySQL 各两次 PASS。
- **P2 2.5 联邦身份绑定**：`BindingStore` 覆盖 JIT 默认关闭、邮箱不隐式合并、state/nonce 指纹、双向确认与管理预置；C4 证据覆盖 C05/C47/C48/C49，含首轮失败原始日志与真库复跑。
- **P2 2.6 静默认证/受限流程**：`prompt=none` 路由、SSO 会话判定与 needs_mfa 受限流程在 handler 测试覆盖，sdk-react `AuthTransaction` 三态含 needs_mfa 分支；ADR-0008/0009 已标注协议与前端衔接落地。
- **剩余边界**：真实浏览器跨域 e2e 复跑、真实外部 IdP/LDAP/SAML、MySQL 业务 profile、真实 Kafka broker、公网域名/CA、K8s、gRPC mTLS、多副本 HA 均为外部环境验收，统一留在 TODO P1-B；14 条 e2e 失败修复与自助联邦绑定 UI 属代码缺口，见 TODO P1-A。

### 15.13 会话/设备管理（2026-12-05）

候选能力「原 3.6 会话/设备管理」自助侧完成；管理端代撤销未做（见下）。未部署。

- **Interface**：`sessionmgmt.Service` 拥有列表、单会话撤销、撤销其他设备的完整语义；调用方只给可信 `tenantID/userID/sessionID`。`sso.Store.ListByUser`（Redis/Memory adapter + 共享 contracttest S09/S10）提供列表；设备 IP/UA 经 `sso.WithDevice(ctx, ...)` 在三个签发点注入，只作展示、不参与授权。
- **撤销复用既有 seam**：`Revoke`/`RevokeOthers` 组装 `TargetSession` Scope 交给 `credentialrevocation.SubjectRevocation`，不重建顺序——sid 撤销标记是 critical（已签发 token 立即 `ErrTokenRevoked`、阻止新签发），会话删除是 secondary；归属校验在 module 内，跨用户/跨租户目标返回 `ErrNotFound`（404），撤销不可用折叠为 503。
- **自助端点**：`GET /api/v1/sso/sessions`、`DELETE /api/v1/sso/sessions/:sessionID`、`POST /api/v1/sso/sessions/revoke-others`，身份只从可信 SSO 会话（`SubjectSessionOnly`）解析，`X-User-ID` 不能授权；handler 测试覆盖身份伪造、跨用户撤销与保留当前会话。
- **未做**：管理端（admin-apiserver）代撤销需要新增 session 级 gRPC RPC（现只有账号级 `RevokeUserTokens`），涉及 proto 生成物，不属于本批；按明确需求再排期。真实浏览器自助页也未实现——端点已就绪，页面范围待定。
- **验证口径**：`go test ./apps/auth-service/... ./packages/go/sdk/...` 全绿，`go vet` 干净；sso 契约新增 S09/S10 覆盖列表范围/过期/设备字段。sid 即时失效由既有 `oidc/revocation_test.go` 证明，本批不重复断言。

### 15.14 构造期收尾：依赖注入 setter 清零（2026-12-05）

§15.10 当时只覆盖了部分模块；本轮把剩余「先构造、后 Set 注入」的 seam 全部收进唯一构造器，并删除请求路径上的“未注入就退化”分支。这是清理，不是新一轮架构候选。

- **唯一构造器**：`handler.NewRouter(RouterDeps)`、`NewOIDCRouter(OIDCRouterDeps)`、`NewCombinedRouter(CombinedRouterDeps)`、`NewWebAuthnRouter(WebAuthnRouterDeps)`、`NewFederationRouter(FederationRouterDeps)`；`grpcserver.NewServer(ServerDeps)`；`accountrecovery.NewService(Deps)`；admin 侧 `NewOrgService` / `NewRBACAdminService` / `NewABACService`。`NewRouterWithDeps` / `NewOIDCRouterWithDeps` 与旧位置参数构造器一并删除，没有兼容壳。
- **OIDC Flow 同源**：`oidc.NewFlow(codes, refresh, keys, admission, clients)` 是唯一构造器；`SetClientReader` 与 `if f.clients != nil` 分支一并删除，Authorize / Exchange / Refresh 一律校验已注册客户端。`WithAuthRequest` 让刷新记录在构造时保留原始授权绑定，测试用显式 client reader 与认证上下文，不再靠 nil 跳过校验。
- **同 seam 装配**：`testsupport.AuthRouter` / `OIDCRouter` / `NewRecovery`、`grpcserver/test_helpers_test.go::newTestServer`、admin `NoopUnitOfWork` 让测试和生产跨同一个构造接口；测试不再通过 setter 事后替换 issuer、auditor、revocation、policy checker 或 challenge store。
- **失败语义收口**：缺失依赖在构造期 panic；运行时的「X is not configured」降级分支删除。`decideSubject` 原先 `auth == nil` 返回「认证已完成」的 fail-open 改为 503；`RBACAdminService.validateBindingRefs` 不再因 users/orgs 缺失跳过跨租户校验；`accountrecovery` 不再用 localhost 冒充 `PAGES_BASE_URL`；`grpcserver` 的 Sessions / Policies 与 `GormStateReader` 的 eligibility reader 都成为必需依赖。
- **保留的显式可选项**：不是依赖注入 setter，而是能力/部署选择——登出 `Backchannel` 未挂载时只做本地撤销（fail-closed）；恢复通知的 `Publisher` 未给时显式装配 `mailerPublisher` 同步适配器，生产用 outbox writer；未启用的 WebAuthn / Federation 模块不挂载时对应端点即 404；`sessionIss.Transactions()` 不存在时授权事务端点 503。`StubAdmission.SetAdmitted` / `SetErr` 与 `Surface.SetSecureCookiePolicy` 是 stub 状态和请求级策略，不属依赖注入。
- **删除的死分支**：MFA 五个入口、SSO 登录/登出/会话管理、introspect、logout、gRPC `GetSession` / `Authorize`、恢复模块的 store / throttle / revocation / publisher / auditor 判空。保留的业务判空（未登录、会话失效、租户拒绝、后端错误）仍按各自 fail-closed 语义上抛。

### 15.15 域名驱动租户发现（2026-12-06）

- **【已实施】** `domain` 唯一收口 DNS 域名归一/校验与邮箱取域名；admin 创建/更新租户时统一小写、去根点、拒绝 scheme/port/path，并以 `ExistsByDomain` 前置检查域名唯一。
- **【已实施】** `auth-service/internal/tenantresolver` 是发现规则的深模块：从不回退默认租户；未知/停用/删除租户是确定性失败，数据源异常是 503。公开只读端点 `GET /api/v1/public/tenant-discovery` 不接收 `X-Tenant-ID`，避免发现发生在租户上下文建立之前。
- **【已实施】** `sdk-js` 的 `discoverTenant` / `forTenant` 与 pages-web 登录页接入：邮箱域名发现后回写 `tenant_id` 并重建客户端；console 登录链接的显式 `tenant_id` 始终优先，不允许被邮箱域名覆盖。租户页面根地址仍只来自部署契约 `PAGES_BASE_URL`，不把 `Tenant.Domain` 猜作页面域名。
- **【存储约束】** 迁移 000033 用 PG partial index / MySQL generated column 表达「未删除且非空租户域名唯一」；数据库约束是最终防线，服务层前置校验只负责返回稳定 409。
- **验证**：PG/MySQL `iam_verify` 均已应用 000033，并以事务回滚探测确认大小写域名冲突被拒绝。Go 全模块 build/vet/test 与前端 typecheck/test 通过。详见 [设计评审 §6.7](reviews/2026-12-05/design-review.md)。

### 15.16 语义化权限码鉴权（2026-12-06）

- **【已实施】** `admincontract` 从稳定 route ID 推导 `permissions.code` 形状的语义 resource 与 action；`PermissionFor(method, fullPath)` 是 HTTP 路由到权限坐标的唯一映射，未声明路由 fail-closed。
- **【已实施】** admin middleware 保留 transport path 给平台授权分支，同时把语义权限坐标放进 `AuthorizeRequest.attrs`；auth-service 策略判定消费语义坐标，`Decision` 下游也只传语义坐标。proto 线格式未变。
- **【已实施】** `policysnapshot` 从 `permissions.code` 构造策略，`console:admin` 在 `rbac` 内归一为 Casbin 通配；`permissions.resource` 列不再是策略真相源。keyMatch2 只服务策略内模式匹配，不再把 URL 模板当权限点。
- **验证**：Go 全模块测试、build/vet 与部署契约检查通过。详见 [设计评审 §6.8](reviews/2026-12-05/design-review.md)。

### 15.17 RBAC deny 优先与职责分离（2026-12-06）

- **【已实施】** Casbin model 增加 `eft` 字段，policy effect 改为 `some(allow) && !some(deny)`；`permissions.effect` 是显式拒绝规则的唯一来源，写路径用 `rbac.ValidateEffect` 拒绝未知值，读取历史行用 `NormalizeEffect` 缺省为 allow。
- **【已实施】** `platform/sod` 拥有互斥角色对规范化与冲突判定的唯一规则；`role_exclusions` 存角色 ID 对并要求 `role_a_id < role_b_id`，策略快照投影为角色 code 对（租户 ID 与顺序均归一化）。
- **【已实施】** 写侧绑定前检查直接持有角色冲突；运行时快照独立检查直接绑定与角色继承祖先，任一互斥对命中即拒绝该作用域的全部权限。历史脏数据或并发绕过写侧时由运行时兜底。
- **验证**：PG/MySQL `iam_verify` 均已应用 000034，双库真库用例验证 deny 覆盖 allow 与 SoD 命中；Go 全模块测试、build/vet 与部署契约检查通过。详见 [设计评审 §6.9](reviews/2026-12-05/design-review.md)。

### 15.18 高级声明的可用性修正（2026-12-08）

- **问题**：§15.6 交付的「高级声明」在页面上只是两个裸 textarea，看不出用途。`features` 在仓库内没有任何消费方（`packages/sdk-js` 的 `PublicTenantConfig` 未声明该字段，登录页与 console 都不读），唯一出口是公开配置端点把它原样吐出；`custom_claims` 的真实效果发生在 token 的嵌套 `custom` 字段里，页面上完全不可见。
- **已实施（仅 console-web）**：面板改为默认收起的「开发者选项」，标题与副标题直接说明「控制台与登录页都不读取，需自行接入」；展开后逐字段给出出口（`GET /api/v1/public/tenants/{tenant}/config` 的 `auth.features`）、生效时机（下次登录或刷新 token 才进入 token）与保留名示例。
- **已实施（可见反馈）**：新增 `tenant-policy.previewCustomClaims`，复用保存时的同一套校验把合法草稿渲染成 `{ "custom": { ... } }` 的 token 片段；非法草稿提示「保存会被拒绝」。空串与 `{}` 都不出预览（前者不改值，后者清空）。
- **未改动**：服务端字段、校验与 `domain.TenantConfig.Validate()` 权威不变；`features` 仍无内置消费方——本次只解决「看不出有什么用」，没有替它造用途。
- **验证**：console 单测 157 条（新增 preview 用例）、`tsc --noEmit`、`e2e/policies.spec.ts` 15 条（含展开后再编辑的两条高级声明用例）在真实 Chrome 下全部通过。

---

## 16. 常见 IAM 议题补充

> 以下保留原始设计议题，2026-11-30 已按用户确认及授权默认选择补齐核心规则。**【推荐默认】**表示已选定的项目默认值，**【远期】**表示尚未纳入基础链路；具体实现和验收状态以专题报告为准。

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
- 数据模型：`sso_sessions` 增加 `device_id` / `fingerprint_hash` / `last_active_at` / `status` 字段。

**【已确认 v0.3】** 默认 `multi`（上限 10）；租户可配允许范围；用户可自行调整；`device_id` 记录 M1 做，指纹采集与 `one_per_device` 后续模块做。

### 16.2 账号生命周期

- **【已确定】** 默认由具备租户级权限的管理员/HR 建号并分配组织；开放注册及邀请可选且默认关闭，邀请不作为内部成员加入前提。组织管理员仅管理已有成员。
- **【推荐默认】** 软删除 + 数据保留期（默认 180 天）；账号停用即时失效所有会话；离职停用对接 SCIM/HR 同步（M3）。
- **【推荐默认】** 用户自助：改密、改绑手机/邮箱（需原凭据 + 新凭据双重验证）、找回账号；首登强制改密（可配）。
- **【推荐默认】** 锁定后自助解锁走验证码，或管理员解锁；解锁事件进审计。

### 16.3 凭据与密码

- **【已实施】** 密码策略：长度 ≥ 8（上限 128），复杂度四项默认关闭、租户可显式开启；密码历史默认最近 5 次不可重用（`history_count=0` 显式关闭），无强制 90 天更换。默认遵循 NIST SP 800-63B：长口令短语优先于字符类别组合。
- **【已实施】** 密码泄露检测：`domain.OfflineLeaked` 内置 SHA-1 弱口令字典；`platform/passwordleak` 支持 HIBP k-anonymity（只发 SHA-1 前 5 位）。`PASSWORD_LEAK_MODE=offline|hibp`：离线是显式模式，HIBP 远端故障/超时返回 503，不静默判为未泄露。
- **【已确认 v0.3】** 错误锁定：默认 5 次失败锁定 15 分钟，次数/时长/递增倍数租户可配；锁定事件进审计并通知用户；支持管理员解锁与自助验证码解锁。
- **【已实施】** 重置 Token 只允许一次改密，默认 15 分钟有效、期限可由租户策略配置；同一输入可确认已提交结果，不能再次改密或延长期限。重置成功作废全部旧代际认证并通知用户，完成与故障语义见 §16.3.1。
- **【已实施】** 哈希算法支持配置切换（默认 SHA-256 预哈希 + bcrypt；`PASSWORD_HASH_ALGORITHM=argon2id` 切换 Argon2id），参数经部署契约注入，哈希串自描述；旧格式仍可校验并在下一次成功认证时透明升级。

### 16.3.1 恢复完成（2026-12-07）

- **模块与 seam**：`accountrecovery.Service.Reset` 保留原有调用 interface；`Completion` 拥有恢复完成的持久提交和回取，生产 database adapter 与确定性 memory adapter 跨同一 seam。输入校验、账号资格、历史校验与完成结果的 locality 收进恢复模块。
- **单次与重试**：恢复权按租户、用途、最新链接和原 TTL 校验；校验失败或未提交的存储失败不提前消费链接。恢复令牌摘要标识同次操作，回取时用当前账号的密码哈希验证同一输入；回执仅保存完成代际，不保存原始令牌、密码、密码哈希或额外的低成本密码校验值。原期限内同链接、同密码只回取已完成结果；不同密码、过期或被替代链接不能再次使用。
- **同事务提交**：复用 `uow.Execute` 的 `operation_records`、租户串行化与 outbox；锁定当前账号后校验密码历史，以锁定行的旧哈希归档。新密码、历史、一次凭据代际递增、`account.password_reset` 审计事实和回执一起提交；不递增无关策略版本。恢复完成使用原生 `audit.logged` 信封，outcome 为 `success`，保留现有 Webhook 订阅和载荷格式；worker 生成审计行，不另发重复改密审计。
- **通知与清理**：已发布品牌可读取且可渲染时，改密通知 envelope 同事务入 outbox，响应丢失后的重试不重复入队；品牌读取/渲染失败取消通知并独立记录投递失败，不使用默认品牌冒充事实。同步邮件 adapter 在完成后才发送。旧凭据的权威失效由同事务代际递增承担；Redis 清理只删除旧代际会话，失败可观察且不把已提交改密改判为失败，也不删除后来建立的新代际登录。
- **故障结果**：账号存储、历史、outbox 或回执无法确认时返回 503；账号不存在/不可认证或恢复权无效为校验错误。提交结果未知保留恢复权，重试查询持久回执；回取还检查当前账号状态和凭据代际，不能确认已被后续改密、全局作废或停用取代的结果。
- **验证**：恢复 interface 的同链接纠正输入、503 重试、过期/替代链接、旧结果拒绝与新会话保留；真实 PostgreSQL 覆盖密码/历史/审计/回执失败回滚、进程重建与响应丢失回取、独立 adapter 并发仅提交一次。数据库与 Redis 不构成分布式事务；memory adapter 不作为 SQL 回滚的证明。遵循 ADR-0005 与 ADR-0011。

### 16.4 MFA

- **【已确定】** 正常 MFA 为密码+TOTP、密码+有效安全密钥断言或本次 UV 成立的独立 Passkey；短信/邮件不作为本项目正常 MFA 基线，验证过的通知/恢复通道独立管理。恢复码采用至少 128 位随机数，初始批次 10 个，单次使用。
- **【已确定】** 身份域最低策略和用户加强设置用于完成认证；组织/应用/资源要求在对应访问时可进一步提高并触发补充认证，不能降低身份域最低要求。平台域默认强制 MFA，组织策略不由普通成员资料修改接口更新。
- **【已确定】** 因子绑定/解绑和恢复需要近期真实认证及对应权限；首次强制绑定、恢复先处于受限事务。详细生命周期及故障语义见 §5.1.5 和 ADR-0009。新设备/异地风险规则作为后续加强，不能替代最低要求。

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
- **【远期】** 权限申请审批流、临时提权（带过期时间）、职责分离 SoD、委托代办、ABAC/ReBAC。

### 16.7 审计与合规

- **【推荐默认】** 审计日志防篡改（哈希链）、不可删除；敏感操作二次确认；登录/登出/权限变更/品牌发布全量记录。
- **【已实施】** 用户协议与隐私政策版本化：`terms_versions` 保存内容、SHA-256 指纹与生效时间；`user_terms_acceptances` 记录版本/IP/UA/时间。注册须一次性同意全部生效版本，条款更新后未同意用户在登录时被拦截；同意事件进入审计。版本由平台启动 seed 发布（幂等、不覆盖历史），页面展示由 `GET /api/v1/terms/active` 提供。
- **【已实施】** GDPR 数据导出与遗忘权：`GET /api/v1/me/data-export`（JSON/CSV）与 `POST /api/v1/me/deletion-request` 只接受可信 SSO 会话；导出剔除密码哈希、TOTP 密文、恢复码摘要和 token，审计视图对 IP/UA 脱敏。删除请求先撤销会话，再在同一事务软删用户并递增凭据代际；默认 180 天后 worker 定时任务硬删业务数据，`deletion_requests` 与审计哈希链作为事实保留。详见 [设计评审 §6.6 R-26](reviews/2026-12-05/design-review.md)。
- **【远期】** 合规报表导出。

### 16.8 联邦与协议（预留，M3 落地）

- **【已确定】** 外部协议仅声明实际实现且验收的入口；JIT 默认关闭，开启也不自动建立组织/角色授权。外部 Claim 及保证映射只能由受控配置维护。
- **【已确定】** 多 IdP 通过稳定来源主体和明确双向身份确认绑定同一账号，不按邮箱隐式合并，不以存在登录态替代近期真实认证。见 ADR-0010。
- **【重要·推荐默认】** **签名密钥轮换**：JWKS 多 key 并存（`kid` 区分），90 天轮换，旧公钥保留至所有 Token 过期；SDK 缓存 JWKS 并支持失败重试与应急吊销。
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

## 17. M1 模块拆解（逐模块实现）

> 本节及后续“已完成”条目保留历史开发记录，不能作为 2026-11-30 的完整业务验收结论。当前问题、规则和远端实测以 [审查总览](archive/2026-11-30/00-OVERVIEW.md) 和 REMOTE-DEV-ENV 为准。

按依赖关系逐个交付，每个模块可独立验收：

| 序 | 模块 | 交付内容 | 依赖 |
|---|---|---|---|
| 0 | 工程骨架 | monorepo（`go.work` + pnpm workspace）、docker-compose、saas/private 配置 profile、CI 基础 | — |
| 1 | 数据模型与迁移 | tenants/orgs/users/user_orgs/apps/roles/permissions/role_bindings/tenant_brandings/sso_sessions/audit_logs 建表；仓储层 tenant 强制注入 | 0 |
| 2 | 租户与组织 | admin-apiserver 租户/组织 CRUD、组织树物化路径维护、管理台页面 | 1 |
| 3 | 用户与账号生命周期 | 用户 CRUD、管理员创建、软删除/停用、双标识、个人中心（改密/改绑/活动设备/会话策略） | 2 |
| 4 | 认证核心 | 账密登录/注册、图形验证码、密码泄露检测、错误锁定、账号枚举防护 | 1, 3 |
| 5 | OIDC Provider | `/authorize` `/token` `/userinfo` `/jwks` `/logout`、PKCE、Refresh 轮换、Client 管理 | 4 |
| 6 | SSO | 中央 SSO Session、`prompt=none` 静默认证、单点登出、用户会话策略生效 | 5 |
| 7 | 托管通用页面 | pages-web 登录/注册/改密/找回（MFA 占位）、品牌白标注入、响应式、管理台品牌配置 | 5 |
| 8 | RBAC | Casbin 组织维度、角色权限 CRUD、数据权限范围声明 SDK | 2, 3 |
| 9 | SDK 与 CLI | sdk-js / sdk-react / sdk-go 基础能力、iamctl 基础命令 | 5 |
| 10 | 审计与通知 | 审计事件、worker、短信/邮件 Provider（阿里云预留）、Webhook 基础 | 1 |

> 模块 4–7 构成最小登录闭环，是最优先打通的主链路；模块 8–10 随后并行补齐。

### 模块 0 / 1 实施状态

- **模块 0（工程骨架）已完成**：go.work + pnpm workspace、三服务 + CLI 骨架、saas/private 配置 profile、docker-compose、前后端最小应用。
- **模块 1（数据模型与迁移）已完成**：
  - `migrations/postgres/000001_init.{up,down}.sql` 与 `migrations/mysql/000001_init.{up,down}.sql`（12 张表，含 `tenants.policy_version`；Session 类数据不建表，存 Redis）。
  - `packages/go/domain`：租户/组织/用户/角色/权限/应用/品牌/身份/审计实体 + 上下文工具（租户/用户/组织注入、系统调用标记）。
  - `packages/go/platform/db`：`Store.Query(ctx, spec)` 强制 `tenant_id` 过滤（构造子 `Tenant()`/`TenantOf(ctx,table)`/`System(reason)`，字段私有、表限定正则校验、System reason 必填），`ResolveTenant` 守卫可独立测试；**旧的 `Store.Scoped`/`Store.Raw` 导出已删除**（2026-11-29 深化，见 HANDOFF §4.22），全仓生产 `.Raw(`/`.Scoped(` 为 0；单元测试已通过。
  - `packages/go/platform/cache`：L1 内存 + L2 Redis 双层缓存（`Layered`）、RedisOnly（Session/验证码）、MQ 失效接口。
  - `packages/go/platform/mq`：`Event` 信封与事件类型常量、`Queue` 接口；适配器见本文件后续小节（`memory` / `rabbitmq` / `kafka`）。
  - 验证：`go build` / `go vet` / `go test` 全模块通过。双方言迁移脚本已在 PG18 与 MySQL 26.10 上实机验证升级 + 回滚。

- **模块 2（租户与组织管理）已完成**：
  - `admin-apiserver` 分层：`internal/response`（统一响应 + 错误码）、`internal/repository`（接口 + GORM 实现 + 内存桩）、`internal/service`（TenantService/OrgService）、`internal/handler`（ServeMux 路由 + httptest 集成测试）、`cmd`（真实 HTTP 服务启动 + 优雅关闭）。
  - 组织树物化路径（`internal/repository/orgpath`）：RootPath/ChildPath/Depth/IsDescendantOf/Reparent/RewriteDescendantPath 纯函数。
  - 组织约束：创建校验父节点与深度上限（根下最多 5 级）、移动防环（不能移到自己或后代下）并批量重写后代 path、删除检查子组织与用户占用。
  - 端点：`POST/GET /api/v1/tenants`、`GET/PATCH/DELETE /api/v1/tenants/{id}`；`POST/GET /api/v1/orgs`、`GET /api/v1/orgs/{id}`、`PATCH /api/v1/orgs/{id}/move`、`GET /api/v1/orgs/{id}/descendants`、`DELETE /api/v1/orgs/{id}`（组织端点要求 `X-Tenant-ID` 头）。
  - 租户隔离：`GormOrgRepository` 等仓储全部经 `Store.Query(ctx, spec)` 注入 `tenant_id`（`TenantOf` 对 JOIN 显式表限定，消除 HANDOFF §292 歧义故障）；系统级查询经 `System(reason)` 豁免（内部 `WithSystemCall`）；LIKE 前缀全部参数绑定。`Store.Raw`/`Store.Scoped` 已不再是公开接口（2026-11-29，HANDOFF §4.22）。
  - **测试**：41 个测试函数覆盖响应格式、错误处理、物化路径、仓储约束、Service 业务规则、Handler 全链路 CRUD。全量 `go test` 通过。
  - 注意：admin-apiserver 的 go.mod 用 `replace` 指向本地 workspace 模块路径，避免 `go get @latest` 解析私有 GitHub 路径失败。

- **模块 3（用户与账号生命周期）已完成**：
  - `repository`：UserRepository 接口 + GORM 实现（双标识查询、软删除、组织关联批量替换）+ 内存测试桩。
  - `service/password.go`：密码策略（长度/大小写/数字/符号/离线泄露字典）、bcrypt cost 12 哈希与校验、哈希透明升级判定。
  - `service/user_service.go`：用户创建（双标识格式+唯一性校验、密码强度、可选组织分配）、查询、更新、启用/停用（发事件）、管理员解锁、软删除、修改密码（验旧+强度+事件）、改绑手机/邮箱、组织关联（主部门校验+去重）。定义 `EventPublisher` 接口供模块 10 的 MQ 实现注入。
  - `handler`：13 个用户端点（CRUD/status/unlock/password/phone/email/orgs/org-users），全部经 `X-Tenant-ID` 租户注入。
  - **测试**：新增 37 个测试函数，累计 72 个；覆盖密码策略全部分支、bcrypt 哈希、双标识唯一性、改绑、事件发布、组织分配与全链路 HTTP CRUD。全量 `go build`/`go vet`/`go test` 通过。
  - 注意：Handler 测试中 orgSvc 与 userSvc 必须共享同一内存仓储实例，否则用户看不到组织（已修正并注释）。

- **模块 4（认证核心）已完成**：
  - 共享响应包提取到 `packages/go/platform/response`，两个服务统一引用。
  - `auth-service/internal/captcha`：标准库生成 PNG 图形验证码（5x7 点阵字模 + 干扰线），`Store` 接口 + 内存实现，一次性消费、大小写不敏感。
  - `auth-service/internal/lockout`：失败计数与锁定策略（默认 5 次锁 15 分钟、递增倍数、24h 上限），`Store` 接口 + 内存实现。
  - `auth-service/internal/usecase`：AuthUsecase 登录（账密校验、账号枚举防护——不存在/停用/密码错统一返回同一错误、锁定检查、失败 3 次后验证码、成功后清零计数）、注册（双标识唯一性、密码强度）、GormUserStore（租户隔离查询）。
  - `auth-service/internal/handler`：`POST /api/v1/auth/login`、`/register`、`GET /api/v1/auth/captcha`（返回 PNG + `X-Captcha-ID` 头），均要求 `X-Tenant-ID`。
  - **测试**：累计 100 个测试函数，全量 build/vet/test 通过。
  - **真实 Postgres 端到端验证通过**：迁移脚本在 PG18 容器（`pgvector`）执行成功，12 张表与 `policy_version` 就位；启动 auth-service 实测注册（201）+ 登录（200）。过程中发现外键约束需先建租户（符合预期设计），已记录。
  - 注意：验证码与锁定存储当前为进程内实现（模块 4 临时方案），生产需换 Redis 实现以支持多实例共享（见 §6.4 存储分层）。
  - **后续已升级**：模块 5 开始时已实现 Redis 版存储（`captcha.RedisStore` 用 GETDEL 原子消费、`lockout.RedisStore` 用 Hash + 事务管道），main.go 通过 `REDIS_ADDR` 接入；真实 Redis 集成测试通过。

- **模块 5（OIDC Provider）已完成**：
  - `internal/oidc/keys.go`：RSA 2048 密钥环、多 key 并存 + `kid`（支持 90 天轮换）、RS256 JWT 签发、标准 JWKS 输出。**2026-12-05 起密钥环按租户隔离**（R-05）：每租户独立 active key 与历史 key，JWKS 端点只返回该租户公钥；discovery 的 `issuer` 与 `jwks_uri` 均是 per-tenant 路径，避免资源端按 issuer 取 JWKS 后跨租户接受 token。
  - `internal/oidc/flow.go`：Authorization Code + PKCE（S256）、授权码一次性消费、Refresh Token 轮换 + **重放检测自动撤销该用户**（经 `credentialrevocation`，见 HANDOFF §4.21）。**CodeStore/RefreshStore 生产已改用 Redis**（`onetime.Credential` + `RedisBackend`，2026-11-29 兑现 §6.4 决策，不再有内存实现生产装配）；refresh 轮换读侧强制校验 C3 user marker（唯一真相源），查询失败 fail-closed 503。
  - `internal/oidc/verify.go`：本地 JWT 验签与 exp/iss 校验（供 SDK 与 userinfo 复用）。
  - `internal/handler/oidc_handler.go`：5 个端点——`GET /.well-known/openid-configuration`、`GET /oauth2/jwks`、`GET /oauth2/authorize`（简化版直接用账密，模块 6 改 SSO Session）、`POST /oauth2/token`（authorization_code / refresh_token）、`GET /oauth2/userinfo`（Bearer 验签）。`GormClientReader` 校验 client_id 与 redirect_uri。
  - `CombinedRouter` 把认证端点与 OIDC 端点挂到同一进程。
  - 环境变量：`AUTH_ISSUER`（默认 `http://localhost{AUTH_ADDR}`）。触发验证码的失败次数阈值**没有环境变量**：唯一来源是租户配置 `LoginPolicy.CaptchaAfter`（默认 3，设 0 表示禁用），由 `tenantadmission` 准入 seam 提供。
  - **测试**：累计 122 个测试函数；含 OIDC 全链路 httptest（discovery → authorize → token → userinfo → refresh）。
  - **真实端到端验证通过**：连真实 Postgres + Redis，curl 实测 discovery/JWKS → authorize（302 + code + state）→ token（RS256 JWT）→ userinfo（Bearer 验签）→ refresh 轮换，全部成功。
  - 本地开发：`docker-compose.dev.yml` 使用已预下载镜像（pgvector:pg18 / mysql:latest / redis:latest / rabbitmq:latest / apache/kafka / mongodb）。

- **模块 6（SSO + 租户可配置策略）已完成**：
  - **租户可配置策略**（用户诉求）：`packages/go/domain/tenant_config.go` 定义 `AuthPolicy`（含 `sso_enabled` 开关、`sso_session_ttl`、`allow_register`）、`PasswordPolicy`（长度/复杂度/泄露检测全部可配）、`LoginPolicy`（验证码阈值/锁定阈值/时长/递增倍数）。空配置或 `{}` 用安全基线默认值；部分字段缺失自动补齐。
  - 管理端点：`GET/PUT /api/v1/tenants/{id}/config`，更新时校验策略合法性并递增 `policy_version`。创建租户时写入默认 JSON 配置。
  - **策略承载列与 wire 契约的唯一声明（2026-12-05）**：`domain.TenantColumns` 声明租户可变列及其中承载权威策略的列；仓储的写列集合与 UoW 版本递增判据都从该声明派生，漂移测试保证实体新增列必须显式归类。`internal/configwire` 拥有全量策略 PUT 与品牌草稿两份声明式 wire 契约，`platform/response.Invalid` 是管理面严格 JSON 校验的唯一错误形状；HTTP adapter 只绑定请求字节。
  - **配置新鲜度与准入（2026-11-29 统一，见 HANDOFF §4.20；2026-11-30 去可选化，见 HANDOFF §4.23）**：auth-service 的 `tenantadmission.Service` 在每次 `Admit` 时轻量查询 `policy_version` 与 L1 缓存对账，不一致即重载，另有 30s TTL 兜底与 `Invalidate` 主动失效——MQ 失效消息丢失也能在下次请求生效（落实 §6.3 的版本对账）。**DB 故障且缓存过期时 fail-closed 返回 503 `STATE_UNAVAILABLE`，不再降级用默认值放行**（安全不变量优先；旧的「DB 故障降级用缓存或默认值」已废弃）。跨区返回 403 且在四个认证入口统一生效、不可降级。region 变更由管理端递增 `policy_version` 触发对账，属最终一致（非实时）。
  - **准入是唯一 port 且构造必需（2026-11-30）**：`TenantAdmission` 是租户配置/地域/策略版本的**唯一** seam，并行存在的第二个配置读取 port 已删除。全部消费者（`AuthUsecase`、`oidc.Flow`、`passwordreset.Service`、`grpcserver.Server`、`CaptchaRouter`、`PublicRouter`、`OIDCRouter`）在**构造函数**上要求 admission，nil 属装配错误并启动期 panic；因此代码里不存在 `admission != nil` 这类分支，`Admit` 的 403/503 只能原样上抛。`policy_version` 也只有一个来源（`Admission.PolicyVersion()`）与一处归一化（`0 → 1` 在 module `Admit` 出口），gRPC 侧不再为「查不到版本」保留沿用 token 旧值的回退。`GET /api/v1/captcha` 与 `GET /api/v1/public/tenants/:t/config` 这两个只读端点同样 fail-closed：**返回 503 而不是默认策略**（改动前它们会退到 `image` 模式 / 默认策略，渲染出与租户真实策略不符的表单，提交后仍会被拒——错误信息比 503 更差）。
  - `AuthUsecase` 经准入 seam 取策略：注册开关、密码强度、验证码阈值全部按租户配置执行，无「配置未注入则用默认值」的降级路径。
  - **SSO 实现**（`internal/sso`）：中央 Session 存 Redis（key `iam:sso:{tenant}:{sid}`，user 索引 Set 便于批量撤销）、滑动续期、HttpOnly Cookie（`iam_sso`）、单点登出撤销全部会话。
  - SSO 端点：`POST /api/v1/sso/login`（创建 Session）、`POST /api/v1/sso/logout`（单点登出）。`authorize` 支持 `prompt=none` 静默认证：无有效 Session 返回 `error=login_required`，有 Session 直接签发 code。
  - **测试**：累计 145 个测试函数，全量 build/vet/test 通过。
  - **真实端到端验证**：PG+Redis 下实测——SSO 登录写 Cookie + Redis Session；`prompt=none` 无 Cookie 返回 login_required、带 Cookie 直接签发 code；租户关闭 SSO 后 login 返回 403；密码策略改为 12 位后 11 位被拒、16 位成功。开关与策略均**即时生效无需重启**。
  - **MySQL 迁移实测通过**：MySQL 26.10.0 容器执行 `migrations/mysql/000001_init.up.sql` 成功，12 张表全部创建。至此 PG18 与 MySQL 8+ 双方言迁移均已实机验证。
  - **access token 即时撤销（2026-11-28；2026-11-29 深化）**：token 增加 `jti`/`sid`；Redis 保存 jti 单点撤销与 sid/user 级撤销时间点；SSO 登出、`/oauth2/revoke`、管理面停用/删除/改密（经 gRPC `RevokeUserTokens`）均使旧 token 立即失效，撤销后重新登录的 token 不受影响。登出增加 Cookie/Bearer 身份校验，防止伪造 `X-User-ID` 把他人下线。**撤销编排已收进 `credentialrevocation` 深模块（HANDOFF §4.21）**：调用方只声明「主体已作废」并原样上抛错误；关键步骤失败 fail-closed 503 且不落库，非关键失败内部聚合；当时改密/停用等改为 revoke-before-write，旧的 `_ =`/warn-only 吞错全删；用户自助密码恢复的当前提交规则见 §16.3.1。详见 HANDOFF §2.3、§4.21。
  - **登录阶段强制 MFA（needs_mfa 端到端，2026-11-29）**：密码正确但用户 `MFAEnabled || RequireMFA` 时，`Login`/`ssoLogin` 返回 401 `NEEDS_MFA` + `mfa_token`（不签 token）；`POST /api/v1/auth/mfa/verify` 接受 `{code, mfa_token?}`，有 token 时经 `mfachallenge` 深模块（复用 C2 `onetime`）原子消费挑战、跨租户校验、验证因子后建立 SSO Session + Cookie；无 token 维持既有 Session step-up。挑战 TTL 300s、重放拒绝、存储不可用 503 fail-closed。设计见 [archive/design/needs-mfa-design.md](archive/design/needs-mfa-design.md)，详见 HANDOFF §4.22。

- **依赖选型（GitHub 实测调研，2026-11-28）**：
  | 功能 | 选定依赖 | Stars | License | 理由 |
  |---|---|---|---|---|
  | JWT/JWK | lestrrat-go/jwx/v3 | 2447 | MIT | 最活跃 JOSE 实现，替换手写 RSA 签名/JWKS |
  | OIDC 流程 | 自研（保留） | — | — | zitadel/oidc 的 Storage 接口 32KB+ 单租户假设，与多租户动态配置冲突；fosite 近一年未更新 |
  | OIDC SDK Discovery | zitadel/oidc/v3 | 1929 | Apache-2.0 | OpenID Foundation 认证，用于客户端 discovery |
  | 字符验证码 | mojocn/base64Captcha | 2363 | Apache-2.0 | 图形模式 |
  | 行为验证码 | wenlng/go-captcha/v2 | 2486 | Apache-2.0 | 点选模式，资源用代码生成避免外部文件 |
  | MFA/TOTP | pquerna/otp | 2979 | Apache-2.0 | RFC 6238 事实标准 |
  | 邮件 | wneessen/go-mail | 1514 | MIT | 活跃维护 |
  | RBAC | apache/casbin | 20515 | Apache-2.0 | 行业标准 |
  | CLI | spf13/cobra | — | Apache-2.0 | Go CLI 事实标准 |
  - **双模式验证码（历史）**：租户 `AuthPolicy.CaptchaMode`（image/behavior）配置默认模式，前端 `?mode=` 可覆盖；该语义已被 §19 取代。`GET /api/v1/captcha` 返回 Challenge JSON，`POST /api/v1/captcha/verify` 校验（图形验字符 / 行为验点击坐标容差 15px）。

- **模块 8 组织树权限继承完善（2026-11-28）**：
  - `packages/go/rbac/enforcer.go`：新增 `CheckInOrg` / `RolesForSubjectInOrg`，策略快照按「租户 + 组织作用域」缓存；`Check` 保留原租户级语义。
  - 继承规则：租户级绑定在所有组织生效；组织级绑定在绑定组织本身生效；`RoleBinding.Inherit=true` 且目标组织是绑定组织的后代（按物化路径 `/root/child/...` 判断）时继承。兄弟组织、祖先方向不生效；无路径信息时 fail closed。
  - 角色继承：可选 `RoleHierarchyStore`（子角色→父角色）映射为 Casbin `g` 关系，带环检测；`OrgTreeStore` / `RoleHierarchyStore` 均为可选接口，不实现时退化为仅精确组织绑定。
  - `org_inheritance_test.go` 新增 11 个测试覆盖上述规则；10 个 Go 模块全量 build/vet/test 通过。详见 `docs/archive/2026-11-29/HANDOFF.md` §4.1。
  - 尚未接入生产 GORM `PolicyStore`（`permissions` 与 `roles` 缺 `role_permissions` 关联表）和 HTTP 鉴权中间件，属于后续工作。

- **审计中心 / Webhook 消费端 worker 已完成（2026-11-28）**：
  - `apps/worker/internal/consumer`：`Dispatcher` 分发 `audit.logged`、`notification.send`、`webhook.deliver`；审计落 `audit_logs`（SHA-256 哈希链 + `event_id` 幂等键 + 租户上下文隔离），通知走 Mailer，Webhook 走 HMAC-SHA256 签名 POST + 指数退避重试；审计落库后自动按租户订阅扇出 Webhook。
  - `packages/go/platform/mq/memory.go`：进程内 `MemoryQueue`（本地/测试用）；跨进程适配器见 §17 后续小节（RabbitMQ/Kafka）。
  - `apps/worker/cmd/worker/main.go`：真实 worker 启动、订阅三主题、优雅关闭；`migrations/{postgres,mysql}/000002_audit_event_id.{up,down}.sql` 增审计幂等键。
  - 限制：默认内存队列不跨进程；可用 `MQ_DRIVER=rabbitmq|kafka` 切换真实适配器（见下文）。详见 `docs/archive/2026-11-29/HANDOFF.md` §4.2。

- **阿里云短信 Provider 已完成（2026-11-28）**：
  - `packages/go/platform/sms`：`Sender` 接口、`NoopSender` 与 `AliyunSender`（阿里云 RPC 签名 v1.1 / HMAC-SHA1 直连 `SendSms`，无 SDK 依赖）；`notify.Notifier` 与 worker `Dispatcher` 均已支持 `channel=sms`。
  - 环境变量：`ALIYUN_SMS_ACCESS_KEY_ID` / `ALIYUN_SMS_ACCESS_KEY_SECRET` / `ALIYUN_SMS_REGION_ID` / `ALIYUN_SMS_SIGN_NAME` / `ALIYUN_SMS_TEMPLATE_CODE` / `ALIYUN_SMS_ENDPOINT`；未配置密钥时 worker 使用 `NoopSender`。
  - 协议与错误路径以 httptest 覆盖，未做真实阿里云账号发信验证。详见 `docs/archive/2026-11-29/HANDOFF.md` §4.3。

- **Kafka / RabbitMQ 队列适配已完成（2026-11-28）**：
  - `packages/go/platform/mq/rabbitmq.go`（amqp091-go）：默认 exchange + routing key=topic，消费者组队列 `iam:<topic>:<group>`，persistent 发布 + 手动 ACK/NACK。
  - `packages/go/platform/mq/kafka.go`（kafka-go）：topic 发布、消费者组订阅、成功 Commit、失败不提交；毒消息提交跳过。
  - worker 按 `MQ_DRIVER` 选择 `memory` / `rabbitmq` / `kafka`；提供可注入 client 接口的单测及环境变量控制的真实 broker 连通测试（默认跳过）。真实 RabbitMQ 4.4.1 与 Kafka 均已实测通过，并修复了默认 exchange 不能绑定（改用 `iam.events` direct exchange）与 Kafka 主题自动创建配置。详见 `docs/archive/2026-11-29/HANDOFF.md` §4.4。

- **Dockerfile 与私有化 Helm 包已完成（2026-11-28）**：
  - `deploy/docker/`：5 个多阶段 Dockerfile（Go 服务 / pages-web nginx / migrate）+ `migrate.sh`（`schema_migrations` 记录版本，实测幂等）；5 个 `iam/*:dev` 镜像已实机构建成功。
  - `deploy/helm/iam/`：单 Chart，4 个组件 Deployment + Service、ConfigMap/Secret/ServiceAccount、Ingress/HPA/迁移 Job；`values-private.yaml` / `values-saas.yaml` 两套 profile，迁移默认关闭。
  - `helm lint` 与默认/私有化/SaaS 三种 values 渲染均通过。详见 `docs/archive/2026-11-29/HANDOFF.md` §4.5。

- **MySQL 业务 CRUD 实机验证已完成（2026-11-28）**：
  - `mysql_integration_test.go`（env `TEST_MYSQL_DSN` 控制）在临时 MySQL 库上覆盖 Tenant/Org/User 仓储 CRUD、组织树、用户组织关联与租户隔离；实测通过。
  - 修复两个适配问题：`ListDescendants` 与内存仓储语义不一致（现含自身）；`ListByOrg` JOIN 后 `tenant_id` 歧义（现显式限定 `users.tenant_id`）。详见 `docs/archive/2026-11-29/HANDOFF.md` §4.6。

- **WebAuthn / Passkey 已完成（2026-11-28，M3）**：
  - `apps/auth-service/internal/webauthn` 基于 go-webauthn v0.18.2 实现注册/断言仪式：Redis `GETDEL` 一次性 session（5 分钟，按租户+仪式隔离）、GORM 凭据仓储（`Store.Scoped` 强制租户隔离）、真实签名计数器更新；注册须有效 SSO Session，登录成功后创建 SSO Session + HttpOnly Cookie。
  - 端点：`/api/v1/webauthn/register/begin|finish`、`/login/begin|finish`、`GET/DELETE /credentials`；RP 由 `AUTH_ISSUER` 推导，`WEBAUTHN_RP_ID/RP_DISPLAY_NAME/RP_ORIGINS` 可覆盖。
  - 新增 `webauthn_credentials` 表与双方言 `000003` 迁移（PG/MySQL 实测升级+回滚）；`domain.WebAuthnCredential.TableName()` 固定表名避免 GORM 复数化。
  - 前端 `sdk-js` 增加 ceremony/凭据 API 与 `createPasskey/getPasskey` base64url 转换；`pages-web` 增加 `/passkey` 页面。虚拟 ES256 认证器真实 roundtrip 与 PG/MySQL 仓储集成测试通过，全 workspace 回归通过。详见 `docs/archive/2026-11-29/HANDOFF.md` §4.7。

- **外部 IdP 联邦 + SCIM 2.0 已完成（2026-11-28，M3 收尾）**：
  - 依赖：crewjam/saml（SAML SP）、go-ldap/ldap/v3、go-cas/cas、x/oauth2（GitHub）；OIDC 复用 `packages/go/sdk` 并新增 `Userinfo`。
  - `apps/auth-service/internal/federation` 统一 `Provider` 适配 OIDC/GitHub/SAML/CAS/LDAP；state 一次性（Redis GETDEL），OIDC PKCE、SAML RelayState 与 CAS service URL 均绑定 state；`UserResolver` 用 `identities` 表做绑定/邮箱关联/JIT 建号（bcrypt cost 12），成功后创建 SSO Session。
  - 管理：`/api/v1/identity-providers`、`/api/v1/scim-tokens`；联邦端点 `/api/v1/federation/*`、`/saml/{key}/metadata`、`/saml/{key}/acs`。
  - `apps/admin-apiserver/internal/scim` 独立 Bearer Token 路由 `/scim/v2/*`；SCIM 是身份供应协议，不参与登录。初版 Users/Groups 映射到现有用户/组织仓储，后已于 2026-11-28 完成 RFC 7643/7644 标准化改造（独立 Group 表、externalId/meta/ETag、filter/投影/PUT/嵌套组），详见 `docs/archive/2026-11-29/HANDOFF.md` §4.10。
  - 新增 `identity_providers` / `scim_tokens` 表与双方言 `000004` 迁移（PG/MySQL 实测 up/down）；`packages/go/platform/secret` 用 AES-256-GCM + `IDP_ENCRYPTION_KEY` 加密 Provider 配置（兼容旧明文）。
  - 测试：HTTP 路由单测、Redis 一次性 state/session 集成、MySQL 仓储集成、三项 env 控制 E2E（`scripts/e2e-m3.sh`）：WebAuthn 注册/断言、OIDC 联邦登录+JIT+SSO、SCIM 用户/组生命周期。限制：SAML/LDAP/CAS 未实机对接外部服务器。详见 `docs/archive/2026-11-29/HANDOFF.md` §4.8 与 §4.10。

- **标准 SCIM 2.0 已完成（2026-11-28）**：
  - `000005_scim_standard` 双方言迁移新增 `scim_groups` / `scim_group_members` / `scim_user_ext`；Group 独立于组织树，`member_type=User|Group` 支持嵌套组，用户扩展表 `user_id` 外键 `ON DELETE CASCADE`。
  - `internal/scim` 拆分为 router/errors/filter/schema/users/groups 六个文件；补齐 `externalId`、完整 `meta` + `ETag`、If-Match（412 `invalidVers`）、filter 操作符与属性投影、`PUT` 整体替换、标准 `scimType` 错误；`/Me` 返回 `noTarget`，`/Bulk` 声明不支持。
  - 新增 PG/MySQL 双仓储集成测试与 RFC 7644 断言 E2E，全部通过；详见 `docs/archive/2026-11-29/HANDOFF.md` §4.10。

- **微信 / 支付宝社交登录 Provider 已完成（2026-11-28）**：
  - `apps/auth-service/internal/federation/social_cn.go` 新增 `wechat_mp`（公众号 `snsapi_userinfo`）、`wechat_web`（开放平台扫码 `snsapi_login`）、`alipay`（网站登录）三类 `Provider` 适配器；仅在 `service.go` 注册，state 一次性、JIT 建号、`identities` 绑定与 SSO Session 全部复用既有联邦链路，无需新迁移。
  - 支付宝用 `smartwalle/alipay/v3 v3.2.31` 做 RSA2 签名/验签；微信用标准库 `net/http` 实现（该 SDK 端点硬编码且全局状态不便多租户测试），支持 `auth_url` / `api_base_url` 覆盖。微信 unionid 优先、无则 openid（应用维度由 provider key 提供）；支付宝以 `user_id` 为 subject。
  - `domain.IdPConfig` 增加三类配置，`admin-apiserver` 的 `validateProvider` 增加必填与验签材料校验，配置继续走 `IDP_ENCRYPTION_KEY` 加密。
  - 测试：5 个 httptest 闭环/错误路径单测、配置校验单测，以及真实 PG+Redis 下 `TestE2ESocialCNProvidersWithRealInfrastructure`（本地模拟授权端点）；详见 `docs/archive/2026-11-29/HANDOFF.md` §4.11。未做真实微信/支付宝账号联调。

- **低优先级技术债清理完成（2026-11-28）**：
  - gRPC 传输安全：env 驱动 TLS/mTLS（未配置仍内网明文），标准 health 服务，客户端重试（仅传输类错误）与三态熔断；详见 `docs/archive/2026-11-29/HANDOFF.md` §2.4。
  - RBAC 生产适配：`000006_role_permissions` 双方言迁移、`GormPolicyStore` 实现全部三个存储接口、`WithRBAC` 组织维度授权中间件（可选注入，superadmin 放行，fail closed）；详见 §4.12。策略快照 TTL 与 MQ 失效已补齐，详见 §4.15。
  - SCIM 剩余缺口：`000007_scim_gaps` 双方言迁移（Core 属性落 users、Token 绑定 user_id）、sort/not/If-None-Match、User.groups 反查、Token 绑定的 `/Me`；`bulk` 按 RFC 7644 明确声明不支持；详见 §4.13。
  - **M4 细粒度 ABAC 已完成**：`000008_abac_policies` 双方言迁移 + `domain.ABACPolicy`；`rbac.Condition` JSON DSL（all/any/not、eq/in/gt/contains/pr 等、${path} 替换）与 `CheckWithAttributes`（deny 优先于 RBAC allow）；`WithABAC` 中间件注入 request/user/org 属性；`/api/v1/abac-policies` CRUD 与策略快照失效。详见 `docs/archive/2026-11-29/HANDOFF.md` §4.14。
  - **策略快照 TTL + MQ 失效完成**：`NewWithTTL` 提供 30s 兜底过期；`mq.Open` 统一驱动；`policy` topic 广播 `policy.changed`，admin 各实例订阅后 `Invalidate`，ABAC CRUD 与组织树变更均发布。详见 §4.15。
  - **运营分析基础完成**：`/api/v1/analytics/overview` 聚合用户/身份/Passkey/SCIM Token/审计数据，返回总量、按日趋势与 Top 操作；只读租户持久化数据，无新迁移。详见 `docs/archive/2026-11-29/HANDOFF.md` §4.16。
  - **企业定制基础完成**：租户 `auth_policy` 新增功能开关与自定义 Claim（保留字段校验），OIDC token 注入 `custom` claim，公开配置暴露 `auth.features`；无新迁移。详见 §4.17。
  - **多区域地域亲和完成**：`000009_tenant_region` 双方言迁移；租户可绑定 region，`AUTH_REGION` 不匹配时由统一准入 seam 返回 403，在账密登录/找回密码/OIDC 签发/gRPC ValidateToken 四入口一致阻断且不可降级（2026-11-29 深化，旧的「仅配置读取入口 gate，403 可在调用方降级」已废弃）。跨区复制/全局流量调度属部署拓扑，不在代码层实现。详见 §4.18 与 §4.20；设计见 [archive/design/tenant-admission-design.md](archive/design/tenant-admission-design.md) 与 [archive/design/tenant-admission-seam-design.md](archive/design/tenant-admission-seam-design.md)。

- **模块 7-10 已完成（基础能力）**：
  - `internal/mfa`：TOTP（pquerna/otp）+ 一次性恢复码 + 租户隔离，SecretStore 接口。
  - `packages/go/platform/mail`：SMTP 邮件发送 + HTML 模板 + NoopMailer（测试用）。
  - `packages/go/rbac`：Casbin 引擎，租户隔离 + 组织维度角色绑定 + 策略缓存与失效。
  - `packages/go/sdk`：OIDC 客户端（zitadel discovery + 授权码/Refresh 流程 + PKCE URL）。
  - `packages/cli`：iamctl（cobra），tenant/org/user 的 create/list/get/delete/move/config/status 子命令。
  - `packages/go/notify`：审计日志（MQ 异步投递 + 失败缓冲重试）+ 通知发送（邮件/短信接口）。
  - **测试**：累计 184 个测试函数，全量 build/vet/test 通过。
  - **真实端到端**：PG+Redis 下实测双模式验证码（图形 PNG base64 / 行为点选图）均返回成功并写入 Redis；OIDC discovery 正常。修复了 ImageGenerator 传 nil context 导致 go-redis panic 的 bug。

- **模块 7 托管页面前端已完成（2026-11-28）**：
  - `apps/pages-web` 实现登录、注册、忘记密码、MFA 四个页面，Apple 风格定稿：左侧柔和渐变品牌区 + 右侧 320px 表单卡片，系统字族与大圆角；**所有页面支持 light/dark 双主题**，默认跟随系统并可手动切换/记忆。
  - `packages/ui` 提供主题与品牌 token，`packages/sdk-js` 提供品牌/配置读取、认证 API 与 OIDC PKCE 授权 URL；`Captcha` 组件支持字符图与点选行为图（含坐标读数与键盘输入模式）。
  - 后端配套公开端点 `GET /api/v1/public/tenants/{tenant}/branding|config`，登录端点支持行为验证码坐标；找回密码与 MFA 校验为明确标注的占位端点。
  - `pnpm typecheck` / `pnpm build` 通过，真实浏览器验证 light/dark、桌面/移动与双模式验证码。详见 `docs/archive/2026-11-29/HANDOFF.md` §3。

- **HTTP 框架切换到 Gin（2026-11-28）**：
  - auth-service 与 admin-apiserver 的 HTTP 层从标准库 `net/http.ServeMux` 切换到 **gin-gonic/gin v1.12.0**（`gin.Engine`。
  - 迁移策略：Router 的 `ServeHTTP` 委托给 `gin.Engine`（gin.Engine 实现 `http.Handler`），因此 184 个测试**一行未改**全部通过；handler 签名改 `gin.Context`，主体用 `w, req := c.Writer, c.Request` 保持；路径参数从 `req.PathValue("id")`（ServeMux 专有）改为 `c.Param("id")`（20 处），路由从 `{id}` 改 `:id`。
  - 两个服务都启用 `gin.Recovery()` 中间件，使用 `gin.ReleaseMode`。
  - **服务间通信（2026-11-28 更新）**：已引入 gRPC（`packages/go/proto/auth.proto`，`AuthService.ValidateToken/GetSession/CheckUsers`）。auth-service 在 `:18090` 暴露权威校验；admin-apiserver 的 Gin 中间件经 `AUTH_GRPC_ADDR` 调用 `ValidateToken`，失败返回 401，`/api/v1/tenants*` 额外要求 `superadmin`。管理面不再直接读 auth-service 的 token/session/user 表。实现见 `apps/auth-service/internal/grpcserver/` 与 `apps/admin-apiserver/internal/auth/`，交接见 `docs/archive/2026-11-29/HANDOFF.md` §2。
  - **Gin 切换真实端到端验证**：两个服务同时启动，实测 OIDC discovery、双模式验证码、`/tenants/t_test` 与 `/tenants/t_test/config` 路径参数解析均正常。全量 build/vet/test 通过，184 个测试函数。

---

## 18. 2026-12-09 授权面实施记录

本轮按 [可执行实施规格](reviews/2026-12-09/implementation-spec.md) 完成七批改造，核心是把「权限点归属」「OAuth 授权面」「资源受众」三件事各自收回到唯一权威源：

| 批次 | 实施结果 |
|---|---|
| D | RBAC 快照加载从全局互斥锁改为 per-tenant 锁；判定路径仍逐次读取权威 `policy_version`，撤销即时生效（ADR-0004 不变）。 |
| A | 管理面权限码由路由显式声明并通过 proto 字段传给 auth-service；不再从路由 id 推导，也不接受 `attrs` 注入授权坐标。 |
| F | 新增 PAR（RFC 9126）、RFC 8414 AS Metadata；OIDC Discovery 与 AS Metadata 共用字段源，issuer 一致；`revoke`/`end_session` 有 per-tenant 路由。 |
| B | 新增 `app_permission_points` 与应用自助端点 `PUT /api/v1/apps/:appID/permission-points`；全量替换、幂等、消失点 deprecated；注册权限点不等于授权。 |
| C | 业务 scope 参与 `Authorize` 判定；授权码与 `client_credentials` 签发都按主体实际 RBAC 权限做交集；业务 scope 只查应用 active 权限点目录。 |
| E | 新增 RFC 7662 `POST /oauth2/introspect`（顶层 `active` 响应、`client_secret_basic`、无效 token 200 `active:false`）；原集中判定改名 `/oauth2/authorize-check`；删除旧 `/api/v1/introspect` 与 JS SDK `introspect()`。 |
| G | 新增 `app_verified_domains` 与 RFC 9728 well-known 挑战验证；业务 `resource_audiences` 不再走静态白名单，必须落在已验证域名下；运行时 `resource` 逐码点精确匹配，不匹配返回 `invalid_target`。 |

配套约束见 [ADR-0013](adr/0013-resource-owned-permissions-and-audience-verification.md) 与 [权限点接入契约](contracts/PERMISSION-POINT-CONTRACT.md)。迁移 000036/000037 同时提供 PostgreSQL 与 MySQL 脚本，均在迁移声明中登记。

### 18.1 集中式判定接口的运行时预算（2026-12-09）

> 本预算适用于资源端集中判定调用 `POST /oauth2/authorize-check`（旧称 introspect）；RFC 7662 token 元数据端点是独立的 `POST /oauth2/introspect`。以下为设计预算，不是实测验收；实际 p99、多副本 HA 与故障演练仍属 [TODO.md](TODO.md) P1-B 外部验收项。

**不变量**

1. 决策权唯一在 auth-service：SDK 不做本地策略计算、不缓存 allow、不本地验签，权限收回必须即时生效（ADR-0004）。
2. 三种结果严格分开：`allowed=true/false` 是正常决策（200）；401 是 token/调用方认证失败（带 `details.error_code`）；503/传输失败/超时是“无法取得可信结论”。
3. fail-closed：决策不可得时资源端返回 503，绝不调用 `next`，不把 401/403 当网络故障重试，也不把网络故障降级为 allow。
4. 调用方必须认证：资源服务端使用 `client_secret_basic`，凭证经 `WithResourceServerCredentials(tenantID, clientID, secret)` 注入；被检查 token 只放请求体。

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

本节是验证码语义的当前真相源；早期的 `captcha_mode` / `captcha_after` 描述保留在历史章节与归档文档中，不再代表现行契约。完整设计见 [验证码链路重设计](reviews/2026-12-09/captcha-chain-redesign.md)。

- **配置契约**：删除互斥 `auth.captcha_mode`，改为两条独立轴 `auth.captcha_image_enabled`（默认关，开 = 每次登录都要求）与 `auth.captcha_behavior_enabled`（默认开，命中风险时要求）。`login.captcha_after` 更名为 `login.behavior_captcha_after`（0–20，默认 3，0 关闭失败次数规则）。公开配置只投影 `captcha_image_enabled`，不再暴露风控阈值。迁移 000038 映射存量字段并递增 `policy_version`。
- **决策归属**：`captcha.Policy.Required(entry, cfg, verdict)` 是「是否挑战、挑战哪种」的唯一 owner；`loginrisk.Assess` 提供 P2 规则信号（失败次数、IP 失败率、标识符 spray、新 IP + 新设备），`loginfacts` 存最近成功登录 IP/UA 摘要。凭据后 step-up 只在密码通过后使用账号历史，避免账号枚举。
- **挑战契约**：`GET /api/v1/captcha?kind=image|behavior`；挑战记录固化 `kind`，校验按记录分派，请求体不再携带类型。需要挑战返回 401 `CAPTCHA_REQUIRED`（带 `details.kinds`），答案错误/过期/重放返回 400 `CAPTCHA_INVALID`，签发未启用的种类返回 400 `CAPTCHA_KIND_DISABLED`。找回密码、注册、重发验证等入口始终要求人机验证，两种验证码都关闭时仍签发图像挑战。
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
- **前端**：sdk-js / pages-web 透传 `client_id`；控制台只渲染 `resolved`，写路径复用 `write-actions` / `http-write-port`；登录页与预览共用 `@iam/ui/branding-view`，不新增第二套 DOM。
