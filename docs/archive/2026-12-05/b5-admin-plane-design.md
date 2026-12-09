# B5 管理面能力设计评审（2026-12-05）

> **归档（2026-12-09）**：本轮 R-16/R-17/R-18 已完成，以下内容只读；当前待办见 [TODO.md](../../TODO.md)，现行设计见 [ARCHITECTURE.md](../../ARCHITECTURE.md)。
>
> 来源：[设计评审报告](../../reviews/2026-12-05/design-review.md) §4 R-16/R-17/R-18 与 §6 批次 B5。
> 目标：会话与设备策略、审计查询 API、Webhook 管理端点。逐项独立实现、独立提交。

## 0. 评审中对原缺陷陈述的事实修正

- **R-16 的 `sso_sessions` 表不存在**：当前 SSO 会话权威存储是 Redis（`apps/auth-service/internal/sso`），
  没有 `sso_sessions` 关系表。原验收口径「`sso_sessions` 具备对应字段」不成立，改为「`sso.Session`
  承载策略所需事实，Redis/Memory adapter 共享契约」。会话展示经 `sessionmgmt.Service` +
  `sso.Store.ListByUser`，不需要新迁移。
- **R-17 的哈希链校验已有实现**：`apps/worker/internal/consumer/audit_chain.go` 已具备
  `AuditChain.Verify`（链重算）、`VerifyCheckpoint`（签名校验）、`verifyChainInTx`。
  管理端应复用同一实现而非另写校验器；需把该能力移到两侧都能依赖的 seam（见 §2）。
- **R-18 的 `webhooks` 表与投递链路已存在**：缺的是管理面 CRUD、密钥加密与投递记录查询。
  `delivery_records`（000023）已记录每次投递的目标、状态、attempts 与错误，直接复用。

## 1. R-16 会话与设备策略

### 1.1 范围定案

| 能力 | 本批做 | 理由 / 边界 |
|---|---|---|
| `session_policy = multi` | ✅ | 唯一支持的策略值；其他值在配置校验阶段拒绝并回退默认，不静默当作 multi |
| `max_sessions`（默认 10） | ✅ | 第 N+1 次登录使最旧会话失效；在 `sessionissue` 签发的同一 seam 执行 |
| `idle_timeout`（分钟） | ✅ | 会话 `Touch` 时按 `LastActiveAt` 判定，超时即 `ErrNoSession` |
| `absolute_timeout`（分钟） | ✅ | 从 `CreatedAt` 起算，覆盖 idle 续期，防止无限滑动 |
| `one_per_device` / `fingerprint_hash` / `device_id` | ❌ | 需设备指纹与隐私评估，维持 ARCHITECTURE §16.1 的「后续模块」 |

### 1.2 seam 与唯一真相源

- **策略定义**：`domain.LoginPolicy` 增 `SessionPolicy string`、`MaxSessions int`、
  `IdleTimeoutMinutes int`、`AbsoluteTimeoutMinutes int`；`WithDefaults`/`Validate`/`Normalize`
  是取值唯一权威。`configwire.tenantConfigFields` 同步声明（漂移契约会强制对齐）。
- **会话事实**：`sso.Session` 增 `LastActiveAt time.Time`、`IdleTimeout time.Duration`、
  `AbsoluteTimeout time.Duration`（空值表示不启用，兼容旧会话）。序列化在 Redis/Memory 之间一致。
- **策略执行**：新增 `apps/auth-service/internal/sessionpolicy` 深模块——
  接口 `Enforce(ctx, tenantID, userID, config) error`，实现拥有「列会话 → 判定超时 → 踢最旧 → 失败语义」。
  `sessionissue.Issuer` 在 `Issue` 内、**Create 之后**调用一次；失败即 fail-closed（503），
  但已建会话需回滚删除——因此 Enforce 在 Create 之前先决定要踢哪些，Create 成功后只做删除。
  更稳妥的实现：把「策略执行」下沉到 `sso.Store.Create` 的 `SessionPolicy` 入参（context 注入，
  与 `WithDevice` 同模式），由 adapter 在写会话的同一 Redis 事务里完成列表与淘汰，避免竞态窗口。
  **采用后者**：`sso.WithPolicy(ctx, Policy)` 注入，`Create` 读取；无策略时按默认基线（multi/10），
  不因调用方遗忘而失去上限。
- **超时判定**：`sso.Store.Get`/`Touch` 统一检查 `LastActiveAt + IdleTimeout` 与
  `CreatedAt + AbsoluteTimeout`，超时返回 `ErrNoSession` 并删除键；共享契约测试 `contracttest`
  增对应用例，Redis/Memory 同一组断言。

### 1.3 验收

- `max_sessions=3` 时第 4 次登录使最早会话 `Get` 返回 `ErrNoSession`，其余 3 个仍有效。
- `idle_timeout=1` 分钟时，超过 1 分钟未活跃的会话 `Get`/`Touch` 返回 `ErrNoSession`。
- `absolute_timeout=5` 分钟时，持续 `Touch` 的会话到第 5 分钟仍失效。
- 配置为 `one_per_device` 时启动/解码失败明确拒绝，不静默降级。
- 既有会话（无新字段）按原行为继续有效，不因新字段缺失被误判超时。

## 2. R-17 审计查询 API

### 2.1 seam 调整：校验能力下沉

把 `apps/worker/internal/consumer/audit_chain.go` 的哈希链与检查点校验移到
`packages/go/platform/auditchain`（新深模块）：

```
Interface: Verifier.VerifyChain(ctx, tenantID) (Head, error)
           Verifier.VerifyCheckpoint(ctx, tenantID) (Checkpoint, error)
           Signer.Sign / Verify
Implementation: 原 verifyChainInTx + AuditChain + HMACCheckpointSigner
```

worker 消费端与管理端查询面共用同一实现——**唯一真相源**，杜绝两套校验语义漂移。
`AUDIT_CHECKPOINT_KEY` 仍是签名密钥来源；未配置时 `/verify` 返回 503（无法验证签名），
不退化成「只校验哈希链就说通过」。

### 2.2 端点与声明

路由走 `admincontract`（写意图唯一 owner 约定）：

| Route ID | 方法 | 路径 | Intent |
|---|---|---|---|
| `listAuditLogs` | GET | `/api/v1/audit-logs` | —（只读） |
| `exportAuditLogs` | GET | `/api/v1/audit-logs/export` | —（只读；`AUDIT_EXPORT` 意图已于 2026-12-07 移除，见 §5.4） |
| `verifyAuditChain` | GET | `/api/v1/audit-logs/verify` | —（只读） |

- 查询参数：`actor`、`action`、`target`、`from`、`to`、`cursor`、`limit`；全部经 `db.QueryTenant`
  强制租户隔离，分页基于 `id` 游标（避免 OFFSET 在大表上退化）。
- 导出：与查询同过滤条件，CSV streaming，最多 N 条（防止一次拉爆），超出返回明确错误而非截断。
- verify：返回链重算结果与最新已签名检查点；篡改任一条记录都能被 `VerifyChain` 检出。

### 2.3 console 接入

`apps/console-web/src/api.ts` 的 wire adapter 改为从真实端点取 `AuditEvent` 列表
（主体 / IP / instant 必须来自后端事实），`data.audit` 摘要可保留但不再作为唯一来源。
`audit-time.ts` 的 code→i18n 与过滤谓词保持不变（它是展示唯一真相源）。

### 2.4 验收

- 管理员分页查询、按条件过滤、导出 CSV；跨租户查询被拒。
- `verify` 检出篡改记录并返回非 200；检查点密钥未配置时 503。
- 契约测试覆盖 `admincontract` 路由/意图绑定（写口由 routeID 表驱动）。

## 3. R-18 Webhook 管理端点

### 3.1 范围定案

| 能力 | 本批做 | 说明 |
|---|---|---|
| CRUD（创建/列表/更新/启停/删除） | ✅ | 租户级；URL、events、secret、status |
| 密钥加密 | ✅ | 复用 `platform/secret.Encrypt`（AES-256-GCM，`IDP_ENCRYPTION_KEY`）；写入加密、worker 读取解密 |
| 测试投递 | ✅ | 发一条受控测试事件入 MQ，返回 202 + delivery id；不伪造成功 |
| 投递记录查询 | ✅ | 复用 `delivery_records`，按 webhook id/事件过滤 |
| 重试与死信 | ✅（策略文档化） | worker 现有指数退避 + `delivery_records.attempts`；达到上限 status=dead，管理端可见 last_error |
| 新迁移 | ❌ | `webhooks` 与 `delivery_records` 已存在，无需新增表 |

### 3.2 seam 与唯一真相源

- **仓储**：`repository.GormWebhookRepository`，`db.QueryTenant` 强制租户隔离，
  Create/Update 经 `secret.Encrypt` 加密 secret；读取列表时 secret 字段以掩码返回（不解密外泄）。
- **服务**：`service.WebhookService` 拥有 URL 校验（仅 https，禁止环回/内网地址——SSRF 防护）、
  events 白名单（对齐 `mq` 事件 code）、测试投递编排（写 outbox，不直连 HTTP）。
- **worker 适配**：`consumer.GormWebhookStore.ActiveSubscriptions` 读取时对 secret 调
  `secret.Decrypt`，不解密或格式非法时跳过该订阅并审计，不阻断其他订阅。
- **路由**：`admincontract` 新增 CRUD/测试/记录路由；本地意图 `WEBHOOK_CREATE`/`WEBHOOK_TOGGLE`/
  `WEBHOOK_DELETE` 由 local 转 live，防止「前端写意图已声明但无端点」的漂移。
- **SSRF 边界**：创建时拒绝非 https、环回地址、私有网段与未解析域名；测试投递同样受此约束，
  不能成为绕过校验的旁路。

### 3.3 验收

- 租户可创建/启停/更新/删除 webhook，列表不泄漏明文 secret。
- 测试投递产生 `delivery_records` 记录，成功/失败状态可查，失败原因可读。
- worker 能解密加密后的 secret 完成 HMAC 签名投递（沿用现有 HMAC 实现）。
- 非法 URL（http/内网/环回）被拒；跨租户访问返回 403/404。

## 4. 实施顺序与提交边界

1. **R-16** — 策略字段 + sso 执行 + 契约 + 文档降级；完成后本地提交。
2. **R-17** — auditchain 下沉 + admincontract/仓储/服务/handler + console wire；完成后本地提交。
3. **R-18** — webhook 仓储/服务/路由 + 加密适配 + 投递记录查询；完成后本地提交。

每步保持 `go build`/`go vet`、相关包测试、`git diff --check` 全绿；真库用例用既有 `iam_verify` 验证库。

## 5. 实施记录

### 5.1 R-16（提交 `548e799`）

已完成：策略字段与校验、sso 两个 adapter 共享策略执行、sessionissue 注入、共享契约 S11-S13、
ARCHITECTURE §16.1 状态修正。auth-service 30 包真库全绿。

### 5.2 R-17

- **下沉实现**：`packages/go/platform/auditchain` 成为审计编码/哈希链/检查点校验的唯一实现。
  `notify.AuditEvent` 改为类型别名，worker 写入侧与管理端校验侧共用同一 `Codec`/`Chain`；
  原 worker 内 `audit_codec.go` / `audit_chain.go` 删除。
- **端点**：`listAuditLogs`（游标分页 + actor/action/target/时间过滤）、`exportAuditLogs`（CSV，
  上限 10000 行，超限报 400）、`verifyAuditChain`（重算链 + 检查点签名；篡改 409，
  无签名密钥 503 fail-closed）。`AUDIT_EXPORT` 当时保持 local 意图（GET 不绑写意图）；
  该意图已于 2026-12-07 移除，导出改为前端直接调用路由，见 §5.4。
- **console 接入**：`api.loadAuditEvents()` 取真实行，action→展示类型分类收口在
  `audit-time.auditTypeFromAction`；审计页事件列表来自端点，overview 摘要仍独立。
  **边界**：导出按钮仍禁用——后端 CSV 端点已交付，但 SDK 的 `request<T>` 只处理 JSON envelope，
  前端下载需扩展 SDK 的非 JSON 响应能力，留作 UI 后续工作。（2026-12-07 已补齐，见 §5.4）
- **验证**：契约测试（85 路由）、handler/service/repository 测试、console 122 单测全绿；
  `TestAuditRepositoryIntegration` 在 PG 验证库通过（租户隔离、游标分页、过滤、CSV、无租户 fail-closed）。

### 5.3 R-18

- **仓储**：`GormWebhookRepository` CRUD + `delivery_records` 只读查询，租户强制隔离；
  创建时 secret 经 `platform/secret.Encrypt` 落库，读模型只返回 `has_secret` 不泄漏明文。
- **服务**：`WebhookService` 拥有 SSRF 防护（仅 https、拒环回/私网/凭据）、
  事件白名单（对齐 `mq` 事件 code，支持 `audit.*` 前缀）、输入校验先于依赖检查、
  测试投递经 outbox 返回 202 + event_id（不伪造投递成功）。
- **worker 适配**：`GormWebhookStore.ActiveSubscriptions` 对 secret 调 `Decrypt`；
  单个订阅解密失败只跳过该订阅，不阻断同租户其他 Webhook。
- **路由**：6 条 tenant 路由；`WEBHOOK_CREATE/TOGGLE/DELETE` 由 local 转 live，
  新增 `WEBHOOK_TEST` live；契约 42 意图 / 91 路由全绿。
- **验证**：service 单测（SSRF/白名单/fail-closed）、`TestWebhookRepositoryIntegration`
  PG 真库（CRUD/跨租户/加密可解密/投递记录）通过；worker、console 测试全绿。
- **既有失败（非本批引入）**：admin 全量下 `TestSoftDeletedBusinessKeyCanBeReused`
  （sysCtx 无 tenant 但 `tenantRepo.Delete` 要求 BindTenant）、
  `TestSeedIdempotentWhenIDsOmitted`（seed 未写 user_org 却要求 active member）、
  `TestE2ESCIMWithRealDatabase`（SCIM patch 500）在干净验证库下仍失败，
  均为此前真库验证批次未覆盖的历史用例，文件不在 B5 改动范围内。

### 5.4 后续变更：审计导出接通与 `AUDIT_EXPORT` 意图移除（2026-12-07）

R-17 遗留的“导出按钮禁用”已补齐，同时清掉了只为标记“功能不可用”而存在的写意图。

- **SDK 非 Envelope 响应**：`envelope.ts` 拆出 `sendEnvelopeRequest`，新增 `requestRawResponse`
  ——成功体原样返回 `Response`，失败仍按 Envelope 语义抛 `IAMError`，错误码不在导出路径上分叉；
  `session.ts` 新增 `TokenSession.requestRaw`，token 获取与 401 刷新重试复用 `request` 的同一套
  单飞逻辑（导出不会绕过 refresh token 轮换）。
- **console 接入**：`api.exportAuditLogs(query)` 请求 `exportAuditLogs` 路由并返回
  `{ filename, blob }`，文件名取自 `Content-Disposition`（只取 basename）；`download.ts` 承担
  `attachmentFilename` 与 `saveFile`（Blob + `a[download]`，对象 URL 延后一拍释放）。
  审计页按钮改为可用的 `PendingButton`，失败内联展示 `describeConsoleError` 结果。
- **过滤语义（边界）**：导出复用列表同一份 `applied`——`actor_like` + UTC `from/to`，服务端全量
  生成，不受已加载页数限制；**事件类型筛选只在已加载行上生效，不参与导出**（分类规则是前端
  `auditTypeFromAction`，后端无等价谓词），页面底部提示已如实写明。导出列是审计原始行
  （含 `sequence` / `hash` 等取证字段），与页面 5 列表格列不同。
- **契约清理**：`AUDIT_EXPORT` 从 `admincontract.Intents` 移除（写意图 44 → 43，localOnly 3 → 2），
  `write-actions.exportAudit` / `write-ports` 参数形状 / 覆盖用例同步删除；`intents.go` 头注释补充
  规则：需要非 Envelope 响应的只读动作不是写意图，前端直接调用已声明路由。
- **验证**：`admincontract` Go 测试（43 意图 / 2 localOnly）与 `go vet` 通过；console-web typecheck、
  139 单测（含导出 401 刷新重试、422 拒绝、文件名解析）与 46 项 e2e 全通过（新增用例断言
  `actor_like` 参数、租户头、下载文件名与内容）。
