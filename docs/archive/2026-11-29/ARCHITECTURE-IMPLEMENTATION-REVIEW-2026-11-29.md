# IAM 架构与实现独立复核：先验证功能正确性（已归档）

> **状态：历史证据，只读保留。** 2026-12-01 移入 `docs/archive/2026-11-29/`。保留原因是它是 A1 启动缺陷的原始复现链条（证据在 [evidence/](evidence/)），后续轮次需要回溯时不能改写或丢弃。

日期：2026-11-29。评审基线：提交 3a67f5d。评审对象为当前实现，历史报告中的“已完成”不作为验收证据。

2026-11-30 后续审查已拆成[总览与六份专题报告](../../reviews/2026-11-30/00-OVERVIEW.md)，补充组织数据范围的业务确认及长期凭据、MQ 等静态问题；远端可按专题逐份实现验证。本文保留上一轮问题与历史复现记录。

**结论：当前不能认定 IAM 的核心功能已经 work。** 编译、类型检查和现有测试健康，但带示例种子的原始 auth-service 无法启动；补齐这个断点后，仍存在组织越权、权限委派提权、MFA 生命周期断点、OIDC 协议不兼容和用户管理操作失败。

本轮发现 5 项 P0、11 项 P1、2 项 P2。P0 包括启动阻塞及可实际造成越权的问题；P1 是核心功能失败、凭据契约错误或部署链路缺口；P2 是功能未闭环及一致性设计缺口。本轮完成评审和复现，业务源码未修改。

## 验证方法与证据边界

使用新建的隔离 PostgreSQL 数据库，执行 PostgreSQL 全部 14 个 up 迁移，并由原始 admin-apiserver 应用 configs/seed.example.json。Redis 使用临时编译的 7.4.7 实例和独立端口，未修改已有数据库或 Redis 服务。

原始 auth-service 在策略预热处退出。为了继续检查后续链路，另用 Go -overlay 构建临时诊断版本：仅在 Snapshot 的四个 checker 调用处补租户上下文。这个版本用于隔离后续缺陷，**不代表原始程序已能运行，也不是可直接合入的修复**；正式修复仍须保留已有的租户不一致拒绝语义。

| 验证 | 结果 | 能说明什么 |
|---|---|---|
| Go build / go vet、make lint | 通过 | 编译与静态检查通过 |
| 原有 Go 测试，重新执行 | 750 个通过记录、55 个跳过记录，含子用例 | 默认门禁仍跳过真实基础设施测试 |
| 前端 typecheck / build | 5 个工作区包通过 | 前端可编译 |
| 前端单测 | 95/95 通过 | 主要是替身与参数映射验证 |
| pages-web 页面 E2E | 68/68 通过 | 后端被 mock，不能证明真实认证可用 |
| 带 PG/Redis 的专项验证 | 最新结果 43 个通过记录、4 个跳过记录 | 初轮 6 个失败记录来自固定夹具缺失；补 t_test 用户后专项重跑 9/9 通过 |
| 原始实现的新增复现断言 | 4/4 失败 | 预热、gRPC 冷加载、邮箱关联、Go SDK 均有实际断点 |
| 真浏览器 console → pages → auth → console | 临时诊断版本下成功，Token 保存、管理数据加载成功 | 单条默认 SSO 正向链路可走通 |
| Helm 3.19.1 lint / private template | 通过 / 可渲染 | 语法通过；配置语义仍存在缺陷 |

未验证 MySQL、RabbitMQ、Kafka、真实 Kubernetes 部署、外部真实 IdP、真实 WebAuthn 验证器。专项验证中两条策略测试仍依赖既有固定夹具而跳过，另两条是 MQ 测试；不能将这些记为通过。

可复核证据：

- [原始启动日志](evidence/startup-original.txt)
- [新增复现断言源码](evidence/critical-probes.go.txt)及[运行结果](evidence/critical-probes.txt)
- [HTTP、授权和生命周期观察](evidence/runtime-observations.txt)
- [真实浏览器联调结果](evidence/browser-live.txt)
- [验证范围和计数](evidence/verification.json)

## P0：启动阻塞与权限错误

### P0-01：策略接口同时要求 tenantID 和租户 context，生产调用未满足契约

位置：apps/auth-service/internal/policysnapshot/snapshot.go:90、source.go:38；cmd/auth-service/main.go:237；internal/grpcserver/server.go:413。

WarmUp 传入启动 context 和 tenantID，GormSource 却要求 context 中已存在相同租户。原始程序带种子启动报 warm up tenant t-bootstrap: db: tenant context missing 并退出。gRPC Authorize 的冷加载也传普通 RPC context；独立真库断言返回 STATE_UNAVAILABLE。定时对账、MQ 重载同样使用非租户 context。

修复：在可信的编排入口绑定租户 context，集中处理空 context 与不一致 context；保留 GormSource 的隔离检查。验收须覆盖有种子的进程启动、普通 RPC context 冷加载、TTL 过期、定时和 MQ 重载，而不是只测手动 WithTenant 的仓储调用。

### P0-02：组织权限检查的组织可由头覆盖，实际数据查询未按组织约束

位置：apps/admin-apiserver/internal/auth/rbac_middleware.go:128；internal/repository/gorm_user_repository.go:69、79；internal/service/user_service.go:186、194。

只给测试用户 A 组织角色。GET /orgs/B/users 不带头返回 403；加 X-Org-ID: A 返回 200，并包含 B 的用户。GET /users 配同一个头也返回 B 用户。授权器检查的是 A，业务实现读取的是 B 或整个租户；WithOrg 不会自动让这些仓储查询按组织过滤。

修复：按目标资源的真实组织进行授权，拒绝路径与头的冲突；集合接口必须带可执行的数据范围条件。用户 ID 操作也须先确定目标的组织归属。验收包含读、改、删及重置其他组织用户，不能只测 Casbin 的布尔结果。

### P0-03：ABAC 的资源所有者来自客户端，可伪造

位置：apps/admin-apiserver/internal/auth/rbac_middleware.go:153；packages/go/rbac/abac.go:89、195。

配置“resource.owner_id 等于 user.id 才允许读取用户”的规则。访问其他用户原本 403；传 X-Resource-Owner 为自己的 ID 后得到 200。引擎保护了 user.id，却把客户端声明当成资源的真实所有者。

修复：资源所有者、所属组织等授权属性从可信仓储或受认证的后端解析；请求头保留为普通请求属性。浏览器的 HTTP introspect 与后端的可信属性通道也须区分来源。

### P0-04：外部未验证邮箱可以关联已有管理员账号

位置：apps/auth-service/internal/federation/store.go:191；providers.go:148。

开启 LinkByEmail 时，Resolver 只按邮箱匹配，不检查 email_verified。真库断言传入新外部 subject、管理员邮箱和 email_verified=false，仍被关联到 u-bootstrap-admin。已有绑定路径检查用户状态，首次按邮箱关联的路径还漏了同样的检查。

修复：默认不做隐式账号关联；需要关联时要求可信且已验证的邮箱，或由当前已登录用户确认绑定。各协议必须提供明确的验证语义，不能将缺失验证信息当成已验证。所有返回用户的分支统一检查状态。

### P0-05：角色管理员可以把自己提升为平台 superadmin

位置：apps/admin-apiserver/internal/service/rbac_admin_service.go:68、157；apps/auth-service/internal/grpcserver/server.go:422；apps/admin-apiserver/internal/auth/middleware.go:95。

给普通测试用户合法的 A 组织角色绑定写权限，不授予平台管理权限。访问租户列表原本 403；通过角色绑定接口给自己绑定当前租户的 superadmin 返回 201；之后租户列表返回 200，并包含其他租户。

superadmin 以普通租户角色的 code 标识，授予接口只验证引用实体的租户归属，不验证调用者的可委派权限。平台权限与租户角色共用命名空间，任意组织的同名绑定又被汇总为平台身份。

修复：平台角色与租户角色分离；保护保留角色的创建、改名、删除、授予和撤销；普通角色管理权限不能委派平台权限。验收必须使用有 RBAC 管理权限、无平台身份的操作者，而不是全程 superadmin。

## P1：核心功能与凭据契约

### P1-01：OIDC 端点使用业务响应包裹，标准客户端和自己的 Go SDK 都不兼容

位置：apps/auth-service/internal/handler/oidc_handler.go:240、370、426；packages/go/sdk/client.go:54、161。

Discovery 的 issuer 等字段被放在 data 下，Token 和 Userinfo 同样使用 response.OK 的业务 envelope。真调用 Go SDK 的 sdk.New 返回 sdk: discovery failed: issuer does not match。JS SDK 恰好解包，所以它的单测和 console 联调掩盖了协议不一致。Go SDK 即便绕过 discovery，TokenResponse 也按顶层字段解码。

修复：标准协议端点输出标准 JSON 和 OAuth 错误；业务 /api/v1 可继续使用 envelope。同步调整 JS SDK。验收用自己的 Go SDK和至少一个独立标准 RP，检查 discovery、code exchange、userinfo 和 refresh。

### P1-02：未区分 Access Token / ID Token，也未验证目标 audience

位置：apps/auth-service/internal/oidc/verify.go:58、98；flow.go:241；apps/admin-apiserver/internal/auth/middleware.go:65。

将 console 的 ID Token 当 Bearer 调管理接口得到 200。注册另一个 RP，取得 aud=review-other-app 的 Access Token，调用管理接口同样 200。租户和签名验证不能代替凭据用途和目标验证。

修复：定义 Access Token 的目标资源与类型，资源入口校验 expected audience 和用途；ID Token 仅供对应 RP 验证登录。明确 client_id、资源 audience 与 scope 的关系。不能因当前 interface 缺少 expected audience 就关闭这个校验。

### P1-03：限流器注入太晚，生产敏感路由全部捕获了 no-op

位置：apps/auth-service/internal/handler/router.go:37、40、63；oidc_handler.go:56、101；cmd/auth-service/main.go:125。

构造器立即注册路由，注册时 limiter=nil；SetLimiter 仅修改字段，已经注册的 handler 不变。配置 login/token 每分钟 2 次后，连续 6 次正确 SSO 登录全部 200；连续 6 次非法 token 请求全部 400，没有 429。账密、注册等普通 Router 路由也有同样的构造问题。

修复：将限流器作为构造依赖，或让已注册中间件在请求时读取依赖。测试必须按 main 的真实构造顺序，通过 HTTP 请求验证 N+1 次拒绝。

### P1-04：仅邮箱创建用户仍被空手机号唯一性预检查拒绝

位置：apps/admin-apiserver/internal/service/user_service.go:109。

示例管理员 phone 为空。再 POST 一个全新的 email、username、password，返回 409 phone already exists。000015 已排除空字符串数据库唯一键，但业务层仍无条件查询空手机号；仅手机号用户也有空邮箱的对称问题。

修复：仅对非空的标识做唯一性预检查，并保持数据库约束为最终防线。验收包括连续创建两个仅邮箱用户、两个仅手机号用户及并发重复标识冲突。

### P1-05：管理台使用 disabled，后端用户状态使用 suspended

位置：apps/console-web/src/write-actions.ts:141；api.ts:117、313；apps/admin-apiserver/internal/service/user_service.go:264。

管理台停用操作提交 disabled，后端只接受 active/suspended，实测返回 400。将相同请求改为 suspended 返回 200。读取适配器也把除 disabled 外的状态映射为 active，实际停用用户会显示正常。

修复：统一领域状态或在 HTTP adapter 中做双向映射。测试真实 UI 停用→刷新→仍显示停用→登录被拒→重新启用，参数透传单测不够。

### P1-06：关闭 SSO 后，普通登录没有建立可用于 OIDC 的认证结果

位置：apps/auth-service/internal/handler/router.go:133；oidc_handler.go:326、347；internal/sessionissue/issue.go:81。

设置 sso_enabled=false 后，/auth/login 正确密码返回 200 和 user_id，但没有 Token、Cookie 或认证事务；/sso/login 返回 403；继续 authorize 返回 login_required。pages 的普通登录后续仍跳 authorize，因此形成登录循环。关闭跨应用 SSO 不应等价于关闭全部 OIDC 登录。

修复：用短期认证事务把账密结果绑定到授权请求；SSO 只决定是否保留可复用的长期会话。验收分别覆盖 SSO 开与关、多个应用、MFA、Passkey 和联邦入口。

### P1-07：MFA enrollment、强制启用和因子恢复没有形成完整生命周期

位置：apps/auth-service/internal/handler/mfa.go:35、198；internal/mfa/totp.go:70；cmd/auth-service/main.go:161；internal/usecase/auth_usecase.go:174。

绑定 TOTP 返回 200，但 users.mfa_enabled 仍为 false，下一次密码登录直接 200。Enroll 只保存 secret；生产 main 没有注入旗标写入端，且 enrollment 没有校验首个验证码后启用的确认步骤。

对未绑定用户设置 require_mfa=true 后，登录返回 NEEDS_MFA，但 enrollment 需要完成后的 SSO 会话，返回 401；尝试验证则为 400 MFA_NOT_ENROLLED。界面提示联系管理员，但当前没有可完成该用户因子绑定的管理入口。

修复：定义未绑定→待确认→已启用→恢复/重置的状态机；首登挑战允许受限 enrollment，验证持有因子后再完成认证；凭据变更需重新认证。TOTP 因子还须有持久化、加密和恢复设计，不能只按临时 Session 数据处理。统一明确 Passkey、联邦认证是否满足租户的 MFA 要求。

### P1-08：租户停用和软删除没有阻止认证

位置：apps/auth-service/internal/tenantadmission/gorm_source.go:25、41、52；internal/tenantadmission/service.go；internal/grpcserver/gorm_state_reader.go:24。

将租户 status 改为 suspended 并递增版本，正确密码 SSO 登录仍 200。将租户 deleted_at 置为当前时间，登录同样 200。TenantSnapshot 没有状态；不存在租户回退默认配置，软删除后仍然存活的用户因此还能被认证。

修复：准入包含租户存在性、生命周期状态、地域和策略。若需要“未配置则默认”，只对已有且 active 的租户适用。验收验证停用/删除后已有 Cookie、Token、refresh、联邦和所有登录入口均不能继续获得授权。

### P1-09：refresh 在可能返回 503 的步骤之前消费并轮换凭据

位置：apps/auth-service/internal/oidc/refresh_store.go:143、154、188；flow.go:182、231；packages/sdk-js/src/session.ts。

在隔离库注入不可解析的租户策略，等待准入缓存过期，使刷新签发阶段返回 503 STATE_UNAVAILABLE；恢复配置后重试相同 refresh token，返回 401 UNAUTHORIZED。此前 Rotate 已写 used 标记及新 token，而客户端没有收到新 token，重试又被当成重放。Rotate 内部也是先 Take 再读取撤销状态，后续故障也会丢失旧凭据。

修复：预检查与凭据提交分阶段，或用有明确约束的幂等刷新事务保存同次请求结果；只保证单次 Redis Take 原子性不够。验收注入撤销读失败、准入失败、新凭据保存失败及响应丢失，明确哪些情况可重试，重试不得误撤销用户全部会话。

### P1-10：创建用户与组织关联不原子，失败响应留下已创建用户

位置：apps/admin-apiserver/internal/service/user_service.go:160、166、555。

创建带唯一手机号、邮箱的用户，同时传不存在的 org_ids，返回 404 NOT_FOUND；查询数据库，该用户名已存在一行。客户端认为创建失败，重试却会撞唯一键。

修复：先完成必要校验，并把用户和组织关联写入同一事务。仍需处理校验后组织被删除的竞态。验收包含组织不存在、关联写失败、重复组织和整个操作回滚。

### P1-11：Helm 配置语法可通过，服务地址和页面数据链路仍不可用

位置：deploy/helm/iam/templates/configmap.yaml、admin-deployment.yaml、auth-deployment.yaml；deploy/docker/nginx-pages.conf；apps/pages-web/src/App.tsx:70。

private template 渲染后，auth/admin 都接收 AUTH_GRPC_ADDR=:18090。它在 auth 中是监听地址，在 admin 中却是远端拨号目标；两个独立 Pod 不会因此互通，必须给 admin 配 auth Service 的 DNS 地址。

Chart 没有注入 CORS_ALLOWED_ORIGINS、PAGES_BASE_URL 等当前页面链路需要的配置。pages 的 Nginx 只托管静态文件，默认 pages UI 却向同源 /api 请求配置；没有 API 代理、明确的前端运行配置或受控 URL 参数就无法工作。Chart 还没有 console 的构建/部署入口。该项是渲染与源码检查，未在真实集群部署。

修复：拆开 gRPC listen/target 配置；补完整域名、跨域、登录页和回调配置及 console 发布方式；提供实际可运行的部署样例。用独立容器/Pod 验证登录和首次数据加载，不能只以 helm lint 为验收。

## P2：实现缺失与一致性设计

### P2-01：部分已展示功能只有 UI 或消费端，没有运行时闭环

位置：apps/console-web/src/write-actions.ts:55；apps/admin-apiserver/internal/handler/router.go:127；packages/go/notify/audit.go:35；apps/worker/internal/consumer/dispatcher.go:28。

- 应用注册/更新、Webhook 管理、品牌发布、策略控制台保存、数据范围、强制登出及审计导出仍有 localOnly 操作；部分后端能力存在，但对应 UI 只改本地数据。新 RP 目前主要靠种子或手工数据库变更注册。
- 审计消费者和存储已经实现，生产 auth/admin 没有调用 Auditor.Record 的生产者接线。多次登录、用户和权限操作后，隔离库 audit_logs 仍为 0。审计页和活动列表仍为演示数据，Webhook 也缺少可消费的这类事件。

修复：给功能建立“入口→领域动作→存储→事件→读取/展示”的验收清单；按实际范围移除、禁用或完成未落地功能。M1 至少需要应用注册和核心认证/授权审计，否则新增产品接入与问题排查不能自助完成。

### P2-02：领域写入、版本更新和消息投递是多次独立提交

位置：apps/admin-apiserver/internal/service/rbac_admin_service.go:38、83；cmd/admin-apiserver/main.go:147；internal/policychange/change.go:44；apps/auth-service/cmd/auth-service/main.go:268。

角色等写入完成后另行 bump，main 的 notifier 在 bump 失败时只记日志；版本递增后发布消息失败也只记日志。进程在中间退出会留下数据已改、版本/事件未完整提交的状态。TTL 提供最终恢复能力，但并不保证原子性或即时撤权。

auth 订阅者默认均为 iam-auth，Chart 没有为每个副本注入唯一身份；MQ 消费组与广播的拓扑还须按驱动确认。每个副本各自维护快照时，不能把“一个副本收到了消息”当成所有副本已重载。本轮未实跑 MQ、多副本故障注入。

修复：在一次数据库事务中提交领域变化、版本和 outbox，可靠发布后由各快照副本消费；明确策略最终一致的最大窗口及紧急撤权路径。测试进程中断、MQ 不可用、重复事件、多个副本和版本重载竞态。

## 架构调整应收敛在哪些模块

现有 auth/admin/worker/两个 Web 的职责划分可以继续使用。现阶段最有价值的是收紧跨模块 interface，而不是增加服务数量。

1. **租户准入模块**：同时解决租户存在、状态、地域和策略；把可信租户与 context 的构造放在同一处，避免每个调用者重复维持两份参数。
2. **资源授权模块**：先解析目标的可信元数据，再判断权限，输出可执行的组织/数据范围。仅返回 allowed 布尔值无法自动约束后续列表查询。
3. **认证完成模块**：统一密码、MFA、Passkey、联邦的认证保证等级；SSO 是完成认证后的会话复用策略。受限挑战、enrollment 和长期凭据应有各自的状态及持久化规则。
4. **凭据协议模块**：标准 OIDC 外部 interface，明确 audience、token 用途和刷新提交语义；业务 envelope 留在业务 interface 内。
5. **权限变更模块**：拥有可委派权限规则、领域事务、版本和可靠事件投递；消费者测试无法代替生产者接线验证。

资源请求应形成以下可验证链路：

~~~mermaid
flowchart LR
    A[凭据与租户准入] --> B[已认证主体]
    B --> C[从仓储读取目标组织与所有者]
    C --> D[RBAC / ABAC 判定及数据范围]
    D --> E[按同一范围读取或写入]
~~~

## 修复顺序与 work 的验收标准

第一批先修 P0-01，让种子启动、冷加载和重载全部运行；同时关闭 P0-02～05 的越权路径。第二批打通标准 OIDC/Go SDK、用户创建与停用、非 SSO、MFA 和刷新故障恢复。第三批完成独立部署和最小产品闭环，再做容量、性能和更多协议扩展。

验收使用全新数据库、完整迁移、受控种子、真实 Redis、独立服务进程和真实浏览器；至少覆盖：

| 场景 | 必须观察到的结果 |
|---|---|
| 带种子启动，随后重启 auth | 启动成功，首次鉴权和缓存重载均成功 |
| console 与标准 Go RP 登录、userinfo、refresh、logout | 标准契约正确；凭据用途/目标一致 |
| 仅邮箱/仅手机号用户创建、分配组织、停用/启用 | 刷新后持久化；失败事务回滚；停用真实生效 |
| SSO 开/关，首次强制 MFA，已有 TOTP，Passkey/联邦 | 所承诺的认证策略均可完成且不可绕过 |
| A 组织操作者访问 B，伪造 owner，普通角色管理员授予平台权限 | 全部拒绝，列表也不泄漏目标数据 |
| 租户停用/删除，旧 Cookie/Token/refresh | 全入口拒绝，不回退默认配置 |
| 刷新中间故障和重试，版本/事件故障 | 结果和重试语义一致；不存在静默半提交 |
| 实际部署的 pages/console/admin/auth | 跨 Pod 鉴权及跨域页面登录成功 |

上述矩阵完成前，应保留“核心功能验收未通过”的结论。当前源码足以支持继续开发，但历史全绿门禁不能替代这些验收。
