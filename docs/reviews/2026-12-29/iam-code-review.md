# IAM 代码审查：潜在缺陷与性能风险

> 审查日期：2026-12-29；基准提交：`fd7dae6`。范围：认证、授权、会话、联邦、管理 API、SCIM、Worker、SDK 与相关前端。结论来自静态代码审查，**未运行复现、集成测试或压测**；风险级别和影响均需在修复前结合生产装配与测试确认。本文是本轮评审快照，不是当前交付状态；状态看 [ARCHITECTURE §15](../../ARCHITECTURE.md#15-当前交付状态2026-12-11)，已知缺口看 [TODO](../../TODO.md)。

## 接手说明

- 以下编号对应本次评审发现，不表示所有问题都已动态复现。高风险问题应先写回归测试，验证触发条件与实际影响，再修改实现。
- 优先级是初步风险排序，不代表线上已发生安全事故。涉及协议、现有决策或外部兼容性的修复，先核对相关契约和 ADR；不要通过放松契约掩盖缺陷。
- 并发和跨实例问题需用真实 Redis、PostgreSQL/MySQL 或 broker 验证；内存替身不能证明生产原子性。
- 修复后的状态依仓库规则回写到 `ARCHITECTURE.md` §15、`TODO.md` 和相关契约；本评审快照不回改，轮次结束后按规则处理。

## P0 候选：认证与授权

### R01 — 仅含内建 scope 的业务 token 可能绕过 scope 覆盖检查

**位置：** [`grpcserver/server.go:470`](../../../apps/auth-service/internal/grpcserver/server.go#L470)、[`scopecheck/scopecheck.go:39`](../../../apps/auth-service/internal/scopecheck/scopecheck.go#L39)、[`oidc_handler.go:814`](../../../apps/auth-service/internal/handler/oidc_handler.go#L814)。契约：[权限点契约 §2](../../contracts/PERMISSION-POINT-CONTRACT.md#2-scope-参与判定)、[ADR-0013](../../adr/0013-resource-owned-permissions-and-audience-verification.md)。

**问题：** `authorizeResolved` 仅在 `HasBusinessScope` 为真时执行 `Covers`。业务客户端只申请 `openid`，或申请的业务 scope 被 `Narrow` 全部裁掉后，只剩内建 scope；此时判定跳过 scope 检查，直接依据主体当前 RBAC 判定。若 token audience 与调用方资源范围均满足，可能访问 token 未授权的业务坐标。当前注释将“只有内建 scope”等同于管理面 token，但 token 内容不足以证明该身份。

`Narrow` 还无条件保留 `console:admin`；该行为在契约和 ADR 中明确写出，不能仅凭函数断言外部客户端能取得它或单独构成越权，应检查客户端登记、权限点注册和实际调用链后确定风险及决策是否需要调整。

**建议与验收：** 基于可信 audience、客户端用途或明确的判定上下文区分管理面与业务资源，业务资源默认要求 scope 覆盖；覆盖仅内建 scope、业务 scope 全被裁剪、跨 audience、正常管理台及 `console:admin` 的端到端用例。若更改后者的既定语义，先确认决策并同步 ADR/契约。

### R02 — 普通会话可重新绑定并替换现有 TOTP，缺少近期认证及原因子校验

**位置：** [`handler/mfa.go:237`](../../../apps/auth-service/internal/handler/mfa.go#L237)、[`handler/mfacomplete.go:201`](../../../apps/auth-service/internal/handler/mfacomplete.go#L201)、[`mfa/gorm_secret_store.go:198`](../../../apps/auth-service/internal/mfa/gorm_secret_store.go#L198)；对照 [ARCHITECTURE §16.4](../../ARCHITECTURE.md#164-mfa)。

**问题：** 会话路径仅解析 SSO 会话即可发起 TOTP enrollment；确认新 pending 密钥后，存储层撤销原 active TOTP 与恢复码。该路径未见近期认证或旧因子确认。持有有效 SSO 会话者可能替换原认证器；是否能获取低保证会话取决于实际租户策略，不能假设强制 MFA 下所有普通会话均为单因子。

**建议与验收：** 为会话绑定和重绑定定义近期认证与当前因子/等价强认证要求，保留首登和恢复受限事务语义。测试旧会话、已有 active TOTP、错误原因子、合法重绑、策略要求变化及失败时旧认证器仍有效。

### R03 — WebAuthn 自助注册缺近期认证、注册审计和独立限流

**位置：** [`handler/webauthn_router.go:248`](../../../apps/auth-service/internal/handler/webauthn_router.go#L248)、[`handler/webauthn_router.go:350`](../../../apps/auth-service/internal/handler/webauthn_router.go#L350)、[`selfservice/module.go:381`](../../../apps/auth-service/internal/selfservice/module.go#L381)。

**问题：** 已登录会话的注册 begin/finish 直接调用 manager，未见近期真实认证检查，也未见与凭据写入同事务的注册审计；对应路由没有声明限流。对照删除 Passkey 路径已有近期认证、用户级预算和审计。窃取长期存活会话后可能添加自己的认证器，具体影响仍受策略和 WebAuthn 验证约束。

**建议与验收：** 在两阶段绑定可信主体与近期认证，增加适当的用户/IP 预算，并将注册事实与凭据写入原子审计；覆盖过期认证、跨账号 ceremony、并发重放、审计故障及正常注册。受限首登/恢复流程不能被普通会话规则误伤。

### R04 — SAML IdP 发起登出没有撤销服务端会话

**位置：** [`federation/providers.go:893`](../../../apps/auth-service/internal/federation/providers.go#L893)、[`federation/service.go:405`](../../../apps/auth-service/internal/federation/service.go#L405)、[`handler/federation_router.go:202`](../../../apps/auth-service/internal/handler/federation_router.go#L202)。

**问题：** SLO 解析得到已验证请求的 NameID，但 handler 只清浏览器 Cookie，没有看到按身份/会话撤销 Redis 会话及关联凭据的调用。Cookie 清除不能使已复制的会话口令或 token 自动失效；SLO 所期望的精确撤销范围和身份映射仍需确认。

**建议与验收：** 明确 IdP subject、SessionIndex 与本地会话的绑定及撤销范围，在权威撤销成功后再响应，并考虑 Back-Channel 通知；测试无 Cookie、多个设备、跨租户、重放及 Redis 故障。

### R05 — GDPR 删除的认证与审计提交边界不完整

**位置：** [`handler/gdpr_handler.go:41`](../../../apps/auth-service/internal/handler/gdpr_handler.go#L41)、[`gdpr/service.go:158`](../../../packages/go/platform/gdpr/service.go#L158)、[`gdpr/store.go:160`](../../../packages/go/platform/gdpr/store.go#L160)。

**问题：** 删除入口仅要求现存 SSO 会话，未见近期认证；是否需要加强需确认产品安全策略。流程先删 Redis 会话，再软删账号并递增凭据代际，最后独立写审计；最后一步失败返回错误时，账号可能已删除且会话已失效，用户无法按原会话重试，且成功删除没有持久审计。删除和后续清理角色/成员关系未见递增 `policy_version`，其对快照、组授权及其他主体的影响需进一步验证。

**建议与验收：** 确认删除的二次认证及恢复语义；账号变更、删除请求和审计事实在同一数据库事务提交，Redis 清理采用可观测、可恢复的后置步骤；测试提交前后故障、重复请求、并发删除与授权版本行为。

## P1：会话、功能与一致性

### R06 — 改密后的旧会话清理与版本化列表相互冲突

**位置：** [`sso/versioned_store.go:60`](../../../apps/auth-service/internal/sso/versioned_store.go#L60)、[`selfservice/module.go:515`](../../../apps/auth-service/internal/selfservice/module.go#L515)、[`accountrecovery/service.go:488`](../../../apps/auth-service/internal/accountrecovery/service.go#L488)、[`authapp/build.go:144`](../../../apps/auth-service/internal/authapp/build.go#L144)。

**问题：** 生产装配向两处清理逻辑注入 `versionedStore`。代际递增后，`ListByUser` 先过滤失效代际，清理循环便无法枚举并删除这些旧会话。凭据代际仍阻止其正常认证，但 Redis 会话及索引可能滞留并占用并发会话配额，影响后续淘汰选择。

**建议与验收：** 提供专用的旧代际安全清理能力，不让展示列表承担清理职责；测试真实 Redis 中旧记录被删除、新代际会话不受影响，以及 MaxSessions 淘汰行为。

### R07 — Redis Touch 可与删除竞态；索引 TTL 可能被缩短

**位置：** [`sso/session.go:279`](../../../apps/auth-service/internal/sso/session.go#L279)、[`sso/session.go:487`](../../../apps/auth-service/internal/sso/session.go#L487)、[`handler/oidc_handler.go:689`](../../../apps/auth-service/internal/handler/oidc_handler.go#L689)。

**问题：** `Touch` 先 GET 再无条件 SET，并在事务管线中更新索引；其间若会话被删除，SET 可重建会话记录，而句柄映射已不存在。具体是否能进一步签发/使用凭据还要结合撤销标记和认证门禁验证。`Create` 和 `Touch` 还按当前会话 TTL 无条件设置用户索引 TTL；同用户不同 TTL 时，短会话可使索引先于长会话到期，导致列表、批量删除和并发上限漏计。

**建议与验收：** 使用 Lua 或 CAS 原子核对会话及句柄后续期，不复活已删除记录；索引 TTL 必须覆盖所有存活会话。用可控交错测试 `Touch` 与单会话/批量删除、淘汰及不同 TTL 会话。

### R08 — 外部 IdP 回调后可能停留登录页或落到错误域名

**位置：** [`pages-web/src/pages/Login.tsx:197`](../../../apps/pages-web/src/pages/Login.tsx#L197)、[`federation_router.go:246`](../../../apps/auth-service/internal/handler/federation_router.go#L246)、[`federation/service.go:96`](../../../apps/auth-service/internal/federation/service.go#L96)。

**问题：** 登录页将当前路径作为 `return_to` 交给联邦流程；回调签发 Cookie 后返回该路径，但登录页未见检测回调完成并继续 OIDC 授权的逻辑。相对路径由 auth-service 响应解析，前后端分域部署时还可能落到 auth 域而非 pages 域。实际代理拓扑、PAR 一次性状态和浏览器流程需复现确认。

**建议与验收：** 定义安全的跨域回跳和一次性继续授权机制；用真实 pages/auth 分域及 RP 完成 OIDC、SAML 和社交 IdP 登录，确认 state/PKCE 不丢失、不产生开放重定向。

### R09 — 新条款可能阻断纯联邦/LDAP 用户完成登录

**位置：** [`authcompletion/completion.go:200`](../../../apps/auth-service/internal/authcompletion/completion.go#L200)、[`federation/service.go:208`](../../../apps/auth-service/internal/federation/service.go#L208)、[`handler/federation_router.go:262`](../../../apps/auth-service/internal/handler/federation_router.go#L262)。

**问题：** 统一认证完成时检查条款；密码和 Passkey 路径可以在登录请求携带待接受版本，但联邦回调和 LDAP 登录未见对应接受机制。未接受新条款的纯联邦用户可能既拿不到会话，也无法使用要求会话的条款接受入口。错误映射是否保留条款错误码需结合 `fedbinding.APIError` 验证，不预设一定返回 503。

**建议与验收：** 设计不提前签发完整会话的受限条款确认流程，覆盖 LDAP、OIDC、SAML、新条款、拒绝及超时重试。

### R10 — Webhook 可配置事件与 Worker 实际 fanout 不一致

**位置：** [`service/webhook_service.go:93`](../../../apps/admin-apiserver/internal/service/webhook_service.go#L93)、[`consumer/dispatcher.go:39`](../../../apps/worker/internal/consumer/dispatcher.go#L39)、[`integrations-page.tsx:14`](../../../apps/console-web/src/pages/integrations-page.tsx#L14)。

**问题：** 配置允许订阅 `user.changed`、`policy.changed`、`branding.changed`、`jwks.rotated`、`notification.send` 等；Worker 的通用 webhook fanout 只在 `audit.logged` 和 `domain.changed` 分支调用。`notification.send` 分支仅发送通知；其他事件是否有可达生产来源及消费路径需逐项核对。UI 还将 `policy.changed` 与 `domain.changed` 显示为同一个“策略变更”标签。

**建议与验收：** 建立事件类型、生产者、topic、订阅者和投递语义矩阵；不支持的事件停止提供或补全可靠投递，避免暴露通知敏感内容。对每个 UI 选项跑生产消息链路并校验去重、重试和标签。

### R11 — SoD 写侧、签发侧和判定侧存在语义差异

**位置：** [`rbac_admin_service.go:284`](../../../apps/admin-apiserver/internal/service/rbac_admin_service.go#L284)、[`rbac/enforcer.go:713`](../../../packages/go/rbac/enforcer.go#L713)、[`rbac/sod.go:5`](../../../packages/go/rbac/sod.go#L5)。

**问题：** 写侧 `enforceSOD` 比较直接绑定角色，运行时判定还展开继承祖先；写侧跨组织汇总绑定，而运行时按作用域检查。`PermissionsForSubject` 汇总所有组织角色计算 scope，租户作用域 SoD 与跨组织 deny 的结果可能和单组织判定不同。签发 scope 不等于最终资源授权，因此不能直接断言凭此绕过 RBAC；需核对设计意图与客户端可用性。

**建议与验收：** 明确写侧和签发侧的组织作用域规则；覆盖继承祖先互斥、互不相交的组织、同组织互斥及跨组织 deny，验证最终授权和签发范围。

### R12 — WebAuthn 完成流程提前消费 MFA 挑战

**位置：** [`webauthn_router.go:228`](../../../apps/auth-service/internal/handler/webauthn_router.go#L228)、[`webauthn_router.go:306`](../../../apps/auth-service/internal/handler/webauthn_router.go#L306)、[`webauthn_router.go:450`](../../../apps/auth-service/internal/handler/webauthn_router.go#L450)。

**问题：** finish 在校验 challenge 的目的、租户及 WebAuthn 断言前消费 MFA token；失败路径未见重签或同次恢复。错误断言或临时故障可能使用户重新开始认证，受限恢复场景尤其不便。浏览器取消若没有发送 finish 请求则不触发此问题。

**建议与验收：** 明确验证失败和基础设施故障的可重试状态，保留防重放和尝试上限；覆盖错误断言、跨租户、暂时性故障及恢复码重绑。

### R13 — 邮箱验证先消费令牌，后写数据库

**位置：** [`accountrecovery/service.go:354`](../../../apps/auth-service/internal/accountrecovery/service.go#L354)。

**问题：** `VerifyEmail` 先 `Take` Redis 令牌，再查用户并更新邮箱验证状态；后续 DB 失败时令牌已经消失，重试无法完成。

**建议与验收：** 设计绑定邮箱的条件提交和可恢复回执，不允许同令牌重复变更或验证新邮箱；测试 DB 故障、响应丢失、改绑与重试。

### R14 — 会话内 MFA step-up 新建会话但未显式回收旧会话

**位置：** [`mfacomplete.go:187`](../../../apps/auth-service/internal/handler/mfacomplete.go#L187)、[`mfacomplete.go:216`](../../../apps/auth-service/internal/handler/mfacomplete.go#L216)、[`sessionissue/issue.go:299`](../../../apps/auth-service/internal/sessionissue/issue.go#L299)。

**问题：** `ReissueSession` 使用 `Issuer.Issue` 创建新会话，而非携带原会话并轮换/删除。普通 step-up 后旧会话可能仍有效并占配额；TOTP 确认导致代际变化时旧会话则应被代际门禁拒绝，但 Redis 记录可能残留。

**建议与验收：** 明确升级与确认时的旧会话撤销语义，测试旧 Cookie、并发上限及代际变化，避免影响其他设备。

### R15 — 风控失败窗口被持续活动延长

**位置：** [`loginrisk/loginrisk.go:111`](../../../apps/auth-service/internal/loginrisk/loginrisk.go#L111)。

**问题：** 每次失败都重设 IP 失败计数与标识集合的 15 分钟 TTL。共享 NAT 下持续零星失败可能使旧计数长期保留，导致正常用户长期触发行为验证码。这是当前实现的滑动过期行为，是否属于产品缺陷需确认预期窗口语义。

**建议与验收：** 明确固定窗口或真正的滚动时间窗口，避免只刷新整个累计值的 TTL；以共享 NAT、持续低频失败和自然恢复做时间可控测试。

### R16 — JWKS 密钥生命周期方法未体现跨副本同步

**位置：** [`oidc/keys.go:206`](../../../apps/auth-service/internal/oidc/keys.go#L206)、[`oidc/keys.go:385`](../../../apps/auth-service/internal/oidc/keys.go#L385)、[`oidc/keys.go:444`](../../../apps/auth-service/internal/oidc/keys.go#L444)、[`oidc/verify.go:70`](../../../apps/auth-service/internal/oidc/verify.go#L70)。

**问题：** `RotateKey` / `RevokeKey` 更新本实例内存与存储；其他实例已知 kid 的验签和已有 active key 的签发未见权威版本复核，`importRecords` 又以追加为主。已加载的旧密钥在多副本轮换或应急吊销时可能继续用于签发/验签。当前检索仅见方法及测试，未确认生产是否暴露调用入口，不能将其当作已验证的线上攻击路径。

**建议与验收：** 明确生产轮换/吊销入口与一致性要求，使用权威版本或可靠失效机制；双实例验证轮换、吊销、消息丢失、JWKS、签发和故障 fail-closed。

## P1：性能与数据规模

### R17 — SCIM 列表每次全量加载并在内存过滤

**位置：** [`scim/query.go:61`](../../../apps/admin-apiserver/internal/scim/query.go#L61)、[`scim/users.go:75`](../../../apps/admin-apiserver/internal/scim/users.go#L75)、[`scim/groups.go:59`](../../../apps/admin-apiserver/internal/scim/groups.go#L59)。

**问题：** 即使只请求一条或按 `userName eq` 精确查询，也先以每批 200 条扫描全租户、补齐关联数据，再在内存过滤、排序与分页。大型租户会放大 SQL 往返、OFFSET 扫描和内存分配；具体查询数、执行计划及耗时需实测。

**建议与验收：** 将可精确保持 SCIM 语义的常见过滤、计数、排序、分页下推到 SQL，其余表达式保留正确回退；考虑 keyset 扫描。以 5 万用户和组成员数据测内存、SQL 数、p95/p99，并验证 totalResults、过滤和分页一致性。

### R18 — 租户行锁串行化业务写入和投递计划

**位置：** [`uow/uow.go:173`](../../../packages/go/platform/uow/uow.go#L173)、[`consumer/dispatcher.go:175`](../../../apps/worker/internal/consumer/dispatcher.go#L175)、[`consumer/delivery.go:51`](../../../apps/worker/internal/consumer/delivery.go#L51)、[`consumer/f2_store.go:120`](../../../apps/worker/internal/consumer/f2_store.go#L120)。

**问题：** UoW 无论是否策略变更都锁租户行；Worker 的 webhook 计划也锁同一行，即使当前订阅为空也可能进入计划。高频同租户写入和事件消费可能争用。租户锁同时承担幂等、策略版本与并发约束，不能直接删除；空订阅也可能需要取消历史 pending 目标。

**建议与验收：** 先量化锁等待、吞吐和事务时长，再拆分锁粒度或无目标快路径；保留变更与版本原子性、回执去重及遗留 pending 记录处理，做并发撤权和故障测试。

### R19 — 运营概览截断为最旧 10,000 条并在内存聚合

**位置：** [`analytics_repository.go:113`](../../../apps/admin-apiserver/internal/repository/analytics_repository.go#L113)。

**问题：** 查询按时间升序 `LIMIT 10000`，窗口内超过上限时较新的事件不进入统计，近期趋势和总数不完整；还会读取完整日志并逐行解析 JSON。

**建议与验收：** 用双数据库兼容的 SQL 聚合或分批准确统计；覆盖超过 10,000 条且新旧日期均有数据的趋势、总数及 Top Actions，测查询计划和内存。

### R20 — 审计链全量重复校验与固定导出超时可能不随规模增长

**位置：** [`auditchain/chain.go:120`](../../../packages/go/platform/auditchain/chain.go#L120)、[`auditchain/chain.go:236`](../../../packages/go/platform/auditchain/chain.go#L236)、[`audit_service.go:88`](../../../apps/admin-apiserver/internal/service/audit_service.go#L88)、[`worker/main.go:260`](../../../apps/worker/cmd/worker/main.go#L260)。

**问题：** 每次校验或检查点导出从链首重算；管理 API 先校验整链再校验检查点前缀，存在重复扫描，且返回值以检查点 sequence 覆盖当前链头 sequence。Worker 对所有租户顺序导出共用 5 秒截止时间，数据增长后有超时风险，具体阈值需压测。

**建议与验收：** 依据可信带外检查点设计增量校验与明确的链头/检查点响应语义，不能削弱篡改检测；多租户及大链路压测，并覆盖篡改、截断、并发追加和检查点不可用。

### R21 — 会话列表存在同一账号重复代际查询

**位置：** [`sso/versioned_store.go:61`](../../../apps/auth-service/internal/sso/versioned_store.go#L61)。

**问题：** 同一用户的每条会话分别调用 `checker.Check`，可能产生 N 次相同账号权威状态查询；会话数越多，列表和清理路径越慢。

**建议与验收：** 同一请求读取一次权威账号状态后比较各会话代际，保持账号停用、存储故障和跨租户 fail-closed；用查询计数测试及真实数据库基准验证。

### R22 — 已发布事件与回执等持久表可能持续增长

**位置：** [`outbox/outbox.go:261`](../../../packages/go/platform/outbox/outbox.go#L261)、[`consumer/delivery.go:219`](../../../apps/worker/internal/consumer/delivery.go#L219)、[`000018_transactional_policy.up.sql`](../../../migrations/postgres/000018_transactional_policy.up.sql)。

**问题：** 已发布 outbox 行被标记而非删除；审查范围内未见 `outbox_events`、`operation_records`、`consumer_receipts`、`delivery_records` 的完整保留/清理机制。增长与长期维护风险需结合运维任务确认；重试扫描依赖原始 outbox 行，幂等回执也有保留要求，不能简单删除。

**建议与验收：** 明确保留期、审计与幂等窗口、未完成投递保护及归档策略；验证清理不破坏重试和重放恢复，并测表规模与索引增长。

## 推荐处理顺序

1. 先复现 R01～R05 的安全边界，确认实际可达性，再决定修复与决策变更。
2. 并行规划 R06～R16 的会话、联邦、投递和认证恢复问题；跨 Redis/DB 的修复需明确故障后的提交语义。
3. 以生产规模数据为 R17～R22 建立性能基线；优先修复已明确造成数据不完整的 R19，再处理瓶颈。
