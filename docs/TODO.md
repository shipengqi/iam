# 待实现与待验收清单

> 维护日期：2026-12-23
> 原则：只列未完成、待验收、候选与明确不做；已完成项从本文件移除，事实写回 [ARCHITECTURE.md](ARCHITECTURE.md) §15、契约或 ADR。候选能力不代表开发承诺。
> 来源：代码现状（以代码为准）、[ARCHITECTURE.md](ARCHITECTURE.md) 中标注【远期】的条目、[contracts](contracts/README.md) 未覆盖的外部验收范围，以及当前评审中尚未关闭的偏差。
> 项目约定：开发阶段不兼容旧数据、不留兼容壳；遵循 deep module（小接口 + 深实现）。

---

## P1-A — 已确认未实现（代码缺口）

### R-14 协议与 DPoP 补齐

- **device_code（RFC 8628）**：未开始；需 device authorization 端点、`urn:ietf:params:oauth:grant-type:device_code` 轮询、`slow_down`/`expired_token` 语义与 CLI 验收。
- **token_exchange（RFC 8693）**：未开始；跨服务委托风险最高，按 RFC 独立排期。
- **DPoP nonce 挑战**：未实现；当前只校验 DPoP proof 与 `cnf.jkt`，没有 nonce 挑战/重放窗口。
- **ReplayChecker 真库/Redis 端到端用例**：未跑；生产装配已有 Redis ReplayChecker，但缺真实 Redis 的多实例去重验收。
- **资源端 SDK 自动提取 DPoP 头**：未实现；当前调用方需自行提供 proof，SDK 中间件没有自动提取/附加选项。

### 身份与前端

- **P1-6：`id_token_hint` / `login_hint` 预填**：后端已解析但未使用，`pages-web` 也没有预填逻辑；要么实现登录页预填，要么停止声明接受这两个参数。
- **自助联邦绑定 UI**：`federation_router` 已有绑定/解绑 API，但 `pages-web` 没有自助页面与入口。

### 邮件

- **退信处理**：未实现；需 DSN/提供商回调解析、退信原因归类与账号通知策略。
- **发送配额监控**：未实现；需按租户/域名统计发送量、配额余量与超限行为。
- **退信告警**：未实现；需告警规则、阈值与运维处置入口。

### 管理面

- **管理端会话代撤销**：未实现；需新增 session 级 gRPC RPC（当前 proto 只有 `GetSession`）、管理端路由与 console 页面；自助侧不在本项范围。
- **自助会话/设备页面**：未实现；需前端入口，后端自助 API 不在本项范围。

### 组织 MFA 策略风险（2026-12-17 审计）

来源：2026-12-17 组织 MFA 策略链路审计（`orgs-page.tsx` / `admin-contract` / `org_service.go` / `orgmfapolicy` / `auth_usecase.go` / `mfa.go` / `webauthn_router.go`）。主链路与因子绑定门禁已打通，以下未闭环：

- **多组织因子交集为空只在认证时 fail-closed**：成员所属组织分别只允许 TOTP / WebAuthn 时，管理端两端都可保存成功且无冲突提示，用户登录/认证复用才返回 503。验收：确定是否在写入或列表提示冲突；若维持现状，需在契约记录聚合语义并补成员命中冲突时的回归用例。
- **缺真实全链路验收**：浏览器 `e2e/org-mfa.spec.ts` 为 mock，真 PG 用例只验证读取隔离，管理端 GET/PUT 与 service 层无策略测试。验收：补“控制台保存 → 落库 → auth 读到 → 登录要求 MFA”的真库/浏览器链路用例。

### 联邦出网加固剩余面

写入期校验已在 `admin-apiserver/internal/service/idp_url.go` 落地：scheme 只接受 `https`/`ldaps`、禁 userinfo、禁 IP 字面量与内网/元数据主机，支付宝证书只接受内联内容。以下仍未覆盖：

- **连接期目标校验**：静态校验看不到域名解析结果，`https://evil.example.com` 仍可解析到 `10.0.0.5`。需在 auth-service 的 OIDC 发现/换码、CAS 票据校验、微信/支付宝 API 调用与 LDAP 拨号上加 dial-time 公网 IP 校验，做法参照 `domainverify.HTTPFetcher` 的「解析与连接绑定同一 IP」。落地前必须先定内网目录策略：LDAP 走公网主机名不现实，需要显式 allowlist 或按 provider 类型的例外，否则该协议不可用。
- **SAML 元数据内嵌端点**：`saml.metadata_xml` 里的 SSO/SLO 地址不经过 URL 字段校验，需在解析元数据后对端点做同一套 scheme/主机校验。
- **验收口径**：上述两项都要有「解析到内网地址时必须拒绝」的自动化用例，不能只靠人工配置检查。

### 数据范围与组织级权限边界

来源：2026-12-17 数据范围审计，对照 [D1 契约](contracts/D1-DATA-SCOPE-CONTRACT.md)、[D2 契约](contracts/D2-DELEGATION-PROVISIONING-CONTRACT.md)、[ADR-0001](adr/0001-separate-account-and-organization-membership.md)、[ADR-0015](adr/0015-tenant-only-org-tree-mutations-and-route-data-scope.md)。

- **控制台作用域协商（可用性，非泄漏）**：`console-web` 不发送 `X-Org-ID`，组织级管理员在 `listUsers`、`listOrgs` 等无组织路径参数的路由上会被中间件直接 403。若目标支持组织管理员使用控制台，需补作用域协商；否则明确控制台仅面向租户级管理员并在文档写明。未做按钮级权限管理：前端不自行计算权限，服务端 403 兜底（2026-12-17 用户确认）。真库范围与并发撤权复跑见 P1-B。

### 2026-12-23 全面代码审查缺陷与缺口（按修复顺序分批）

来源：2026-12-23 全栈功能与安全审查（覆盖 `auth-service`、`admin-apiserver`、`worker`、`packages/go/*`、`migrations/`、前端与 JS/React/Go SDK）；每完成一项即从本节删除。批次 1（安全与权限边界）、批次 2（核心认证与协议链路）及批次 3 主要项（Webhook 投递查询/通配/多目标 ACK、RabbitMQ 重连、品牌 MySQL 兼容、SCIM 2.0 缺陷、前端与 SDK 关键 Bug）均已修复并补充回归测试，以下为剩余项：

#### 批次 3 剩余杂项

- **联邦适配器与 Auth 剩余杂项缺陷**：LDAP 错密码 503 与漏 `sAMAccountName`/自定义映射、SAML/CAS 多值 `groups` 截断、SAML HTTP-POST SSO 循环、支付宝 `open_id`/`auth_base`、Back-Channel Logout dial-time SSRF 防护、`par`/`revoke`/`introspect`/`authorize-check` DB 故障转 503、`mfa/confirm` 重试幂等与因子前置校验、`sso.versionedStore.ListByUser` 代际过滤、自助撤销会话补发 Back-Channel、`accountrecovery` 大小写用户名、点选验证码单点绕过、联邦 `Prebind` 撤销旧绑定/并发锁/singleflight 上下文隔离、`MemberRepository.RolesForUsers` 继承范围泄漏、`CreateBinding` 先鉴权再查存在性与 SoD、重复键 409 映射、`IdP`/`SCIMToken` 删除不存在资源返回 404、`SMTPMailer` 免认证中继支持。
- **前端剩余小项**：有效恢复码进入重绑页的红色错误横幅（`auth-transaction.ts`）、`OrgsPage` 删除确认框成员/绑定数占位展示（`api.ts`/`orgs-page.tsx`）、无 `tenant_id` 且 `t-bootstrap` 不存在时阻断邮箱域名租户发现（`pages-web/src/App.tsx`）。

#### 待补功能缺口（2026-12-23 审查）

- **认证与账号生命周期**：用户自助改密端点、自助 TOTP 状态/关闭/恢复码重生成端点、登录透明密码哈希升级（消费 `LoginResult.NeedsRehash`）、密码重置清除账号锁定、JWKS 签名密钥轮换/应急吊销/过期旧钥清理、`logout-all` 补发 Back-Channel Logout、`mfa/confirm` 会话路径按用户限流。
- **托管页与 SDK**：`pages-web` `/consent` 授权同意页与 `/api/v1/me/grants` 管理、服务条款展示与同意交互、外部 IdP / LDAP 登录入口、GDPR 自助导出/注销 UI、`@iam/sdk-js` 登出/撤销/自定义 `scope`/Node 兼容、`packages/go/sdk` 自定义 `scope`/`request_id`/`Revoke`/`ClientCredentials`/DPoP 客户端。
- **管理台与后台治理**：`console-web` 补齐已有后端契约 UI（应用 Secret 轮换、角色删除、组织移动、SoD 互斥角色、SCIM 组→角色绑定、受控角色委派 D2、权限 `allow`/`deny` 效果、组织成员状态暂停/恢复、用户 CSV 导出、审计链校验、Webhook 投递记录与完整编辑、6 项缺失租户策略字段）；接线 `AppDomainService.ApplyLifecycle` 跨租户定时复验、Worker 定时导出审计签名检查点、`delivery_records` 后台重试扫描器、服务账号应用删除/转换时清理孤儿 `role_bindings`、SCIM 发现端点 `ListResponse` 与单项路由及单资源 `attributes`/`excludedAttributes`、`AppPermissionService.Apply` 按 `active+deprecated` 限流、`GormTenantRepository.Create` 纳入 UoW 审计、SAML `/slo` 路由与 OIDC 仅 ID Token 支持、联邦映射查询/管理端解绑接口及死配置字段（`CAS.ServiceURL`、`SAML.*`、`LDAP.*Attr`）落地。

### 测试

- **浏览器 e2e 14 条失败**：需修复 `branding`、`flows`、`mfa-enroll`、`i18n` 等既有失败并取得全绿记录；不是单纯换环境补跑。
- **授权面全链路 e2e**：`demo-rp` 的授权码全链路需在真实依赖下跑通并留存记录（全局验收清单）。
- **SSO 会话单点登出 e2e**：`sso.Store` 契约 S01～S16（含句柄/口令不可互换、跨租户按句柄删除、MaxSessions 淘汰）已在 MemoryStore、miniredis 与真实 Redis 7（`TEST_REDIS_ADDR`）下通过，键布局 `iam:sso:*`、`iam:sso-handle:*`、`iam:sso-user:*`（用户索引为 ZSET，score=到期毫秒）随之在真实 Redis 上确认；登录→单点登出→其他设备会话失效的全链路 e2e 仍未重跑。

---

## P1-B — 外部依赖与部署验收待完成

下列验收不能由本地单测、mock 或已完成的代码路径替代；对应能力状态见 [ARCHITECTURE.md](ARCHITECTURE.md) §15：

- **邮件与消息**：真实 SMTP / broker、邮件实际到达、SPF/DKIM/DMARC、真实 Redis 限流计数与多实例 token CAS；退信处理、发送配额监控、退信告警的代码缺口见 P1-A。
- **部署与域名**：部署域名 DNS/TLS、公网域名与 CA、K8s 集群部署、gRPC mTLS、真实 Kafka broker、MySQL 业务 profile、多副本 HA。
- **可信代理与客户端 IP 验收**：ECS 部署脚本已从代理 Docker 网络注入 `TRUSTED_PROXIES`，Helm 默认按 Pod CIDR 注入并传给前端 nginx；需在真实 ECS/K8s 入口确认多客户端限流互不共享桶、客户端伪造 `X-Forwarded-For` 被覆盖、审计/ABAC 记录真实来源 IP。
- **前端镜像非 root 冒烟**：`Dockerfile.pages` / `Dockerfile.console` 已换成 `nginx/nginx-unprivileged`（UID 101、监听 8080），需重新构建镜像确认容器以 101 启动、`:8080/healthz` 与 `/config.json` 可访问，并在真实集群确认 Helm `pages`/`console` 在只读根文件系统 + emptyDir 下不重启。
- **运行时非 root 与迁移 Job 冒烟**：ECS 常驻服务已移除 `user: "0:0"` 与种子挂载（镜像内 `iam` 用户运行），`Dockerfile.migrate` 改为 `iam` 用户，Helm 迁移 Job 已补非 root/只读根/降权 securityContext；需在真实 ECS 重建确认一次性 `--initialize-only` 仍能读取 0600 种子且运行期容器 UID 非 0，并在真实集群确认迁移 Job 在只读根下成功执行。
- **Helm 可靠性与 ECS 脚本加固验收**：Chart 已补默认资源、HPA 省略 `replicas`、PDB/反亲和/`preStop`、`/healthz`+`/readyz`、worker 健康端口与 `auditCheckpoint` 卷、`values.schema.json` 校验；ECS 脚本已移除全局 prune、改由 Compose `migrate` 服务迁移、参数化 SQL/JSON/shell、检查证书 30 天有效期并补服务健康检查与 discovery 冒烟。需在真实 ECS/K8s 环境重建并升级验证：HPA 不被固定副本数覆盖、PDB/反亲和生效、探针不误杀、只读根下 checkpoint 卷可写、`--wait` 与冒烟按预期通过。
- **Helm 安全默认与 gRPC mTLS 集群验收**：Chart 已将 `RABBITMQ_URL` / `REDIS_URL` 移入 Secret、DB DSN 默认 `sslmode=require`、prod 强制启用 gRPC mTLS（证书挂载 `/etc/iam/grpc-tls`）并在 `appEnv=prod` 时拒绝空 Ingress TLS；管理端 Ingress 默认关闭且开启时必须配置来源白名单。需在真实集群渲染并部署验证：gRPC 证书 Secret 挂载后 auth/admin 互认成功、Ingress TLS 与 admin 白名单按预期生效、DB 使用 TLS 连接。
- **入口安全头与 CSP 验收**：三份 nginx 已统一输出 HSTS/CSP/XFO/nosniff/Referrer-Policy/Permissions-Policy，并限制请求体、代理超时与 `Host` 转发；ECS 额外启用 TLS 套件/会话硬化与未知 Host `444` 默认 server。需在真实 ECS/Helm 入口用浏览器与 `curl -I` 确认：安全头实际到达、未知 Host 被断开、托管登录/控制台/品牌外链 Logo 不被 CSP 拦截、既有 e2e 不因 CSP 或 2 MiB 体积上限失败。
- **浏览器与身份源**：真实外部 IdP/LDAP/SAML 对接、完整浏览器全链路 e2e 的真实依赖复跑。浏览器侧不再调用 introspect；资源端鉴权由服务端 `client_secret_basic` 调用 `/oauth2/authorize-check`；14 条 e2e 失败修复与自助联邦绑定 UI 见 P1-A。
- **授权面真库/全链路**：000036/000037 在 PG/MySQL 双库实跑、demo-rp 全链路 e2e 仍未见完成记录（全局验收清单）。
- **数据范围与组织树权限边界真库验收**：在真实 PostgreSQL / MySQL（设置 `B1_DB_DSN` / `B1_DB_DRIVER`）下实跑 `TestDataScopeEnforcementRealDB` 与 `TestD1RealDependencies`，验证组织列表/子树 SQL 分页前过滤、已结束成员关系（`ended_at IS NULL`）隔离以及事务内撤权绕过请求级策略快照（[ADR-0015](adr/0015-tenant-only-org-tree-mutations-and-route-data-scope.md)）。

本地单测、内存 adapter、mock 与真库指定批次验收只能证明代码路径与已声明的边界，不证明外部系统行为。

### 1.5 邮件可达性（运维前置）

来源：[ARCHITECTURE.md](ARCHITECTURE.md) §15、[测试环境邮件验收清单](runbooks/email-delivery-acceptance.md)。

- 2026-12-04 用户确认目前只有测试环境，尚无验收收件邮箱；实际收件验收保持待办。
- 准备邮箱后，在测试部署验证注册、补验证、找回和改密通知的实际到达及链接可用性，检查 SPF/DKIM/DMARC、退信处理、发送配额监控。
- 验收：留存投递、失败告警及管理员兜底操作证据；SMTP 发送成功、通知入队和浏览器 mock 测试不能替代实际收件验收。退信/配额/告警代码缺口已拆入 P1-A。
- 生产启用强制邮箱验证前，需完成管理员恢复兜底的部署与运维验收。

---

## 候选能力 — 需先确认需求或技术依据

来源：[ARCHITECTURE.md](ARCHITECTURE.md) §6.1、§11、§16.6～16.10；以下不是已批准的开发排期。

- **RBAC `dom` 表示与逐元组权限缓存**：先证明现有隔离模型有缺口或有性能瓶颈，不为匹配文档表示而重写；缓存必须满足 [ADR-0004](adr/0004-authoritative-permission-revocation.md) 的即时权限收回要求。本地 JWKS 验签按 ADR-0004 明确不做。
- **租户级配额（未实现）**：用户数/应用数/API QPS/邮件条数及超限告警、限流；生产 SaaS 按容量与滥用风险提前评估，明确超限行为（§16.9）。
- **权限申请审批流、临时提权、用户级委托代办、ABAC 扩展/ReBAC（未实现）**：先确认客户场景；基础 ABAC、互斥角色 SoD 与 D2 受控角色目录委派不覆盖这些场景。
- **合规报表（未实现）**：需明确适用客户与合规需求（§16.7）；本项不等同于 [ARCHITECTURE §16.7](ARCHITECTURE.md#167-审计与合规) 中的 GDPR 导出/遗忘权。
- **租户自助开通/降级、平台运营后台扩展（未实现）**：需产品决策；tenant 创建当前属平台运营动作，不放进 console-web，现有独立平台管理不等于租户自助开通（§16.9）。
- **异地多活、单元化、认证服务跨区部署（未实现）**：由可用性目标、区域要求与预算驱动（§16.10）。

---

## 明确不做（避免重新拾起）

- **短信找回/短信验证**：暂不做（用户 2026-12-03 确认）；账号恢复固定走邮件，不因已有 sms 通道而改变。
- **多租户 loop 之外的租户自助开通**：见 ARCHITECTURE §16.9【远期】与项目长期约定。
- **旧接口兼容层**：开发阶段不兼容旧数据、不留 deprecated 包装。

---

## 维护提示

- 完成某项后：从本文件删除，把结论写进 `ARCHITECTURE.md` 的对应章节或新 ADR。
- 新增待办时写清楚**来源链接**与**验收口径**，不要只写「待完善」。
- 不仅根据架构文档的旧“未实现”标记新增待办；待验收不等于未实现，候选能力不等于已批准开发。
