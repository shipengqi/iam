# 仓库与文档架构（Agent 操作手册）

> 本文件是 agent 进入仓库的**唯一入口**。它回答四件事：代码在哪、依赖朝哪走、规则写在哪、状态只能记在哪。
> 最后核对：2026-12-31。仓库结构或文档分层发生变化时，先改本文件，再改实现。

## 1. 开工前固定阅读顺序

1. 本文件。
2. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) 的 §0～§3（目标、部署形态、服务边界）和 §15（当前交付状态）。
3. [docs/TODO.md](docs/TODO.md) 中与任务相关的条目。
4. 与任务相关的 [docs/contracts/](docs/contracts/README.md) 契约。
5. 与任务相关的 [docs/adr/](docs/adr/0001-separate-account-and-organization-membership.md) 决策。
6. 代码入口和测试。

不要从 `docs/reviews/` 开始读。评审是某一轮的证据快照，不是现状；现状看 §15、契约和代码。

## 2. 顶层目录：每样东西只放一处

| 路径 | 放什么 | 不放什么 |
|---|---|---|
| `apps/` | 可独立部署的服务和前端应用：`auth-service`、`admin-apiserver`、`worker`、`pages-web`、`console-web`、`demo-rp` | 可复用的库、跨应用共享代码 |
| `packages/` | 可复用库：`go/*`、`cli`、`sdk-js`、`sdk-react`、`ui` | 可独立部署的进程、页面应用 |
| `migrations/` | `postgres/` 与 `mysql/` 两套同序号迁移 | 业务代码、临时修数脚本 |
| `configs/` | 环境变量示例、种子数据 | 真实密钥、生产配置 |
| `deploy/` | Docker、ECS、Helm 部署物 | 应用业务逻辑 |
| `scripts/` | 验收、迁移校验、e2e 编排脚本 | 长期运行的业务逻辑 |
| `api/` | 预留的 OpenAPI 目录（当前仅占位） | 手写接口真相；接口事实在 `docs/contracts/` 与代码 |
| `examples/` | SDK 使用示例 | 生产依赖 |
| `docs/` | 设计、决策、契约、状态、待办、流程、评审 | 代码、生成物、归档副本 |
| 根目录 | `go.work`、`pnpm-workspace.yaml`、`Makefile`、`GLOSSARY.md`、本文件 | 散落的临时说明 |

判断一个新文件放哪：**能部署选 `apps/`，能复用选 `packages/`，讲规则选 `docs/`，跑一次选 `scripts/`。**

## 3. 代码地图与依赖方向

### 3.1 Go 模块

| 模块 | 职责 | 允许依赖 |
|---|---|---|
| `apps/auth-service` | OIDC/OAuth2、登录与 MFA、会话、撤销、联邦、验证码、RBAC 判定、gRPC 判定服务 | `platform`、`domain`、`rbac`、`proto`、`notify`、`sdk` |
| `apps/admin-apiserver` | 管理 API、SCIM、组织/用户/应用/策略配置、审计查询、应用品牌 | `platform`、`domain`、`rbac`、`proto` |
| `apps/worker` | 消费 MQ：审计、通知、Webhook 投递 | `platform`、`domain`、`notify` |
| `packages/go/domain` | 纯领域类型与规则：实体、凭据代际、OIDC 策略、`recentauth` 近期认证门禁等 | 标准库和极少量基础库 |
| `packages/go/rbac` | Casbin enforcer、条件判定、策略模型 | `domain` |
| `packages/go/platform` | 基础设施适配：DB、Redis、MQ、outbox、审计链、邮件、短信、限流、UoW 等 | `domain`、`rbac` |
| `packages/go/proto` | `auth.proto` 与生成的 gRPC 代码 | 无内部依赖 |
| `packages/go/sdk` | Go 资源端 SDK：gRPC `Authorizer`、HTTP `HTTPIntrospector`、中间件 | `proto` |
| `packages/go/notify` | 通知投递 seam | `platform` |
| `packages/cli` | `iamctl` 与契约生成器 | `platform` |
| `examples/sdk-authorize` | Go SDK 接入示例 | `sdk` |

依赖图（箭头 = import）：

```text
auth-service ──> platform ──> rbac ──> domain
     │              │           │
     ├─> rbac ──────┘           └────> domain
     ├─> domain
     ├─> notify ──> platform
     ├─> sdk ──> proto
     └─> proto

admin-apiserver ──> platform / domain / rbac / proto
worker ──────────> platform / domain / notify
cli ─────────────> platform
```

硬规则：

- `packages/go/*` **不得** import `apps/*`。
- `domain` 保持纯领域，不 import DB、HTTP、Redis、MQ。
- `rbac` 不碰基础设施；策略读写由 `platform` 或应用层组装。
- 跨应用共享代码只能进 `packages/`，不能 import 另一个应用的 `internal/`。
- 新增模块或改变依赖方向时，同步更新本表、`go.work` 和 `Makefile` 的 `GO_PKGS`。

### 3.2 前端包

| 包 | 职责 | 允许依赖 |
|---|---|---|
| `packages/ui` | 共享 React 组件、品牌渲染、i18n | `react` |
| `packages/sdk-js` | 浏览器/Node SDK：托管登录、OIDC、API 客户端 | `ui` |
| `packages/sdk-react` | React hooks 与组件绑定 | `sdk-js` |
| `apps/pages-web` | 托管登录、注册、找回、MFA、品牌页面 | `ui`、`sdk-js`、`sdk-react` |
| `apps/console-web` | 管理控制台 | `ui`、`sdk-js`、`sdk-react` |
| `apps/demo-rp` | 第三方接入样例，全栈 e2e 的真实证据 | `sdk-js` |

硬规则：应用可以依赖包，包不能依赖应用；`pages-web` 与 `console-web` 不互相 import；`demo-rp` 只走公开 SDK API，不复制控制台私有逻辑。

### 3.3 跨服务与数据流

- **管理端写路径**：`console-web` → `admin-apiserver` HTTP → 同事务 `uow` 写 PostgreSQL 与 outbox → `worker` relay → MQ → 消费者。管理端不直连 broker；审计与策略失效只经事务 outbox 发布。
- **管理端判定**：`admin-apiserver` → `auth-service` gRPC（`Authorize`、`ValidateToken`、`GetSession`、`ClearLockout`、`CheckUsers`、`RevokeUserTokens`），不保存策略真相。
  `internal/auth.Middleware` 一次解析路由权限、目标组织和请求属性，单跳授权成功后直接绑定完整身份与组织上下文，再进入数据范围门禁。
- **托管登录**：`pages-web` → `auth-service` HTTP（`/oauth2/*`、MFA、会话）→ PostgreSQL / Redis。
- **第三方接入**：`demo-rp` → `@iam/sdk-js` → `auth-service` 授权码流程；资源端 → Go SDK → `POST /oauth2/authorize-check` 或 gRPC。
- **会话与一次性状态**：Session、Refresh Token、授权码、PAR、限流计数在 Redis；关系数据在 PostgreSQL/MySQL。
- **MQ**：默认同一 group 的实例竞争消费；消息只传播失效/投递提示，权限收回以权威 `policy_version` 为准。

### 3.4 读代码的顺序

按“入口 → 装配 → 表面 → 能力 → 适配器”走，不要从目录名猜行为：

1. 进程入口：`apps/<app>/cmd/<app>/main.go`。
2. 依赖装配：`internal/authapp/build.go`、`internal/adminapp/build.go`、worker 的 `config.go`。
3. HTTP/gRPC 表面：`internal/handler/router.go`、`public_router.go`、`internal/grpcserver/server.go`。
4. 能力包：`internal/authcompletion`（统一认证完成、待完成挑战与登录交付）、`internal/authz`（HTTP/gRPC 共享的令牌授权与内省判定）、`internal/oauthauthorization`（PAR、授权与同意续接）、`internal/sessionlogout`（共享撤销与 Back-Channel 协调）、`internal/oidc`、`internal/mfa`、`internal/sso`、`internal/datascope`、`internal/appbranding` 等。
   React SDK 的 `AuthTransaction` 持有租户发现、安全策略读取、MFA 续试与授权交付；`IamProvider` 绑定宿主页面，事务清理不释放在途提交槽。托管页只提交意图、读取事务快照，不自行维护发现状态或挂载重置。
   管理端的 `service.MemberService` 统一成员视图与成员关系读写；`internal/authhost` 适配 auth-service 的锁定状态读取、解锁与邮箱验证请求。
   控制台的 `console-read` 管理全局、分页和子资源读取及加载租约；`draft-collection` 管理单对象编辑与写响应基准；`write-transaction` 通过 HTTP 传输执行注册的写意图，并持有实例级待处理状态，领域投影保持纯函数。页面通过 `store` 的读取 hooks 或 `use-draft-collection` 接入，不自行维护请求取消与失效刷新。
   控制台的 `oidc` 只组装部署配置、导航与标签页存储，登录校验和管理请求共用一个 SDK `IAMClient` / `TokenSession`。托管登录、回调完成、登出 URL 与通用页面链接由 `sdk-js` 持有，认证界面通过 `console-error` 在渲染期翻译 SDK 错误。
5. 共享适配器：`packages/go/platform/*`；其中 `deliveryledger` 统一 Webhook 载荷与事件目录、消费收据、独立投递账本、租户级投递查询和运营表保留清理，供管理端与 worker 共用。策略：`packages/go/rbac` 与 `internal/policysnapshot`。
6. 领域类型：`packages/go/domain/*`。
7. 测试：同包 `*_test.go`；跨模块用 `make test` / `make test-e2e*`。

搜索建议：先按契约 ID 或能力名搜 `docs/contracts`，再在代码里搜同名包、路由或错误码。示例：

```bash
rg "authorize-check|Authorize\(" apps packages
rg "C3|refresh_commit|credential_version" apps packages docs/contracts
```

## 4. 文档分层：一份文档只回答一个问题

| 位置 | 回答的问题 | 权威性 | 什么时候改 | 绝对不写 |
|---|---|---|---|---|
| [AGENTS.md](AGENTS.md) | 怎么在这个仓库工作 | agent 操作约定 | 目录、依赖方向、记录规则变化时 | 具体功能状态 |
| [docs/README.md](docs/README.md) | 文档从哪读、怎么维护 | 导航索引 | 新增/移动文档时 | 功能实现细节 |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | 系统应该是什么样、为什么这样分工 | 设计真相源；§15 是唯一状态看板 | 设计、边界、状态变化时 | 逐轮命令日志、详细接口字段 |
| [docs/adr/](docs/adr/0001-separate-account-and-organization-membership.md) | 为什么必须这样，否掉了什么 | 现行决策约束 | 新增决策或推翻旧决策时 | 实现进度、待办清单 |
| [docs/contracts/](docs/contracts/README.md) | 已经对外承诺什么接口事实 | 已实现并验收的服务端事实 | 接口实现并验收后 | 未来计划、未实现草案 |
| [docs/TODO.md](docs/TODO.md) | 还差什么、哪些是候选/不做 | 缺口账本 | 发现缺口、完成或放弃时 | 已完成项的历史、重复状态 |
| [docs/runbooks/](docs/runbooks/remote-dev-env.md) | 这一项怎么操作/怎么算验收通过 | 可执行流程 | 环境或验收步骤变化时 | 长期状态结论 |
| `docs/reviews/` | 某一轮发现了什么 | 时点证据，不可回改 | 新的一轮开始时新建目录 | 被当作现状引用 |
| [GLOSSARY.md](GLOSSARY.md) | 领域词是什么意思 | 术语定义 | 术语新增或含义变化时 | 实现状态、方案论证 |

一句话记法：

- **应该是什么样** → `ARCHITECTURE.md`
- **为什么必须这样** → `adr/`
- **已经承诺什么** → `contracts/`
- **这一项怎么验** → `runbooks/`
- **还差什么** → `TODO.md`
- **实际是什么样** → 代码 + 测试

## 5. 状态只允许有一个出口

### 5.1 唯一状态看板

`docs/ARCHITECTURE.md` §15 是**唯一**回答“这个能力现在做到哪了”的地方。每行必须包含：能力、状态、依据（契约、ADR 或章节）。

§18～§20 是授权面、验证码、应用品牌三次改造的**现行实现事实**，可由 §15 引用；它们说明“怎么实现”，不承担“是否完成”的汇总结论，也不作为第二状态看板。

固定状态词：

| 状态 | 含义 |
|---|---|
| 已验收 | 在真实依赖（PG/Redis/MQ/真实外部服务）下通过 |
| 已实现，外部验收待 | 代码与本地测试完成，外部环境未验 |
| 部分实现 | 能力只覆盖一部分，剩余项在 TODO |
| 未实现 | 尚未开始 |
| 候选 | 有想法但未批准开发 |
| 明确不做 | 已决定不做，避免反复捡起 |

### 5.2 其他文档的状态边界

- **ADR**：`status` 只表示决策状态（`accepted` / `superseded`），不表示代码状态。不要写“已实现/未实现/仍待完成”。需要指向现状时链接 §15、契约或 TODO。
- **contracts**：开头可以声明“覆盖范围 + 验收日期/环境”，这是契约适用范围，不是进度条。不要写“下一步”“待完成”。
- **TODO**：只放未完成项。完成一项就**删除**该项，并把事实写入 §15 或契约；不要保留“已完成”流水账。
- **reviews**：发布后不再修改。结论合并进 §15/TODO/契约/ADR 后，删除原文档。
- **runbooks**：可复用流程保留；一次性验收清单在结论回写后删除。
- **GLOSSARY**：只定义词，不记录状态。

### 5.3 改状态的固定动作

1. 确认证据级别：单测、真库集成、真实外部环境，三者不能互相替代。
2. 改 `ARCHITECTURE.md` §15 对应行，补依据链接。
3. 从 `TODO.md` 删除或调整对应条目。
4. 若接口已验收，新增/更新 `contracts/` 并在开头写清验收范围。
5. 若决策变了，新增 ADR，旧 ADR 标 `superseded`，不重写旧决策正文。
6. 运行 `make check-docs`。

## 6. 按变更类型记录

### 6.1 新功能

1. 在 `ARCHITECTURE.md` 找到对应机制；没有就先补设计。
2. 需要取舍且会影响后续实现的，新增 ADR。
3. 实现放在正确的 app/package，遵守 §3 的依赖方向。
4. 补单测；涉及真实依赖的补集成测试。
5. 接口稳定并验收后写 `contracts/`。
6. 更新 §15；从 `TODO` 删除对应缺口。
7. 需要操作步骤的，写 `runbooks/`。

### 6.2 修 bug

1. 先确认它违反的是哪份契约或哪条 ADR。
2. 复现并补回归测试。
3. 修实现；不要顺手改契约来“配合”错误行为。
4. 若状态变化，只改 §15；若留下未修部分，写进 `TODO`。
5. 不把 bug 修复过程写进 `ARCHITECTURE.md`。

### 6.3 改变已生效的决策

1. 新建 `docs/adr/NNNN-kebab-title.md`。
2. 在正文写清背景、决策、代价、被否方案。
3. 旧 ADR 只改 `status: superseded` 并链到新 ADR，不改旧决策内容。
4. 同步 `ARCHITECTURE.md` 的对应章节。
5. 不把“为什么改”写进契约或 TODO。

### 6.4 新增或修改接口

1. 先改实现与测试。
2. 验收后更新对应 `contracts/`，保持“当前事实”而不是“变更史”。
3. 生成物不要手改：控制台契约用 `make gen-contract`，部署契约用 `make gen-deploy-contract` 并以 `make check-deploy-contract` 校验。
4. 更新 §15 的状态与依据。

### 6.5 一轮评审

1. 建 `docs/reviews/YYYY-MM-DD/`，只放这一轮。
2. 记录范围、证据（命令/日志/提交）、缺陷编号、修复批次。
3. 修复完成后，把仍有价值的事实并入 §15、TODO、contracts、ADR。
4. 删除整轮目录；需要追溯原文时查 git 历史。**不建 `docs/archive/`。**

### 6.6 专项验收

1. 在 `docs/runbooks/` 写清步骤、通过标准、证据要求。
2. 执行并留存证据。
3. 结论写回 §15/TODO；一次性清单删除，可复用环境手册保留。

## 7. 命名与格式

- ADR：`docs/adr/NNNN-kebab-title.md`，front matter 至少包含：
  ```yaml
  ---
  status: accepted
  date: YYYY-MM-DD
  decision_source: <用户确认/评审/规格来源>
  ---
  ```
- 契约：`docs/contracts/<ID>-<NAME>-CONTRACT.md`，首段写覆盖范围、验收日期与环境、未覆盖项。
- 评审：`docs/reviews/YYYY-MM-DD/<topic>.md`。
- 迁移：`migrations/{postgres,mysql}/NNNNNN_name.up.sql` 与 `.down.sql`；两方言同序号、同语义。
- 日期统一 `YYYY-MM-DD`；文件名用小写 kebab-case，契约 ID 用大写。
- 文档内链接一律用相对路径；移动文件后必须全量重算。
- 不保留 `docs/archive/`；历史原文查 git。

## 8. 提交前自检

```bash
make check-docs          # 相对链接、失效路径、过期引用（无 make 时：node scripts/check-docs.mjs）
git diff --check         # 空白与冲突标记
make test                # Go 单测
make lint                # go vet + 前端 typecheck（改了前端时必跑）
```

人工确认：

- [ ] 功能状态只写在 `ARCHITECTURE.md` §15，没有在 ADR/契约/TODO 里重复。
- [ ] 完成的 TODO 已删除，未做的缺口有验收口径。
- [ ] 新决策有 ADR；旧 ADR 没有被改写。
- [ ] 新接口已验收才进 `contracts/`。
- [ ] `reviews/` 没有被回改；过期轮次已合并并删除。
- [ ] 没有新增 `docs/archive/` 或对已删文档的引用。

## 9. 明确不做

- 不建 `docs/archive/`，不保留“以防万一”的归档副本。
- 不在 ADR 里记录实现进度。
- 不把评审文档当现状引用。
- 不在多份文档里维护同一状态。
- 不把未验收接口写进 `contracts/`。
- 不把逐轮命令、日志、临时结论写回 `ARCHITECTURE.md`。
- 不让 `packages/` 反向依赖 `apps/`，也不跨应用 import `internal/`。
