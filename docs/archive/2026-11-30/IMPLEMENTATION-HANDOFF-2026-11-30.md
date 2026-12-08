# IAM 审查后实施交接：新 session 入口

> **状态：已完成归档，只读历史。** 2026-12-02 移入 `docs/archive/2026-11-30/`。本轮指定批次 A1～G 已于 2026-12-01 全部验收，没有待执行批次；文中“当前续接点”“下一批”均属当时语境。后续扩展（公网域名/CA、K8s、mTLS、Kafka、MySQL 业务 profile、真实外部提供方）需新建独立验收记录。当前索引见 [docs 索引](../../README.md)，仍有效的接口契约见 [../../contracts/README.md](../../contracts/README.md)。

交接日期：2026-11-30。本机仓库：/Users/C5406922/code/iam。审查源码基线：3a67f5d2e2208680d177a89876060877b81357a7。目标开发机：47.114.47.216。

当前已完成详细审查、规则与环境准备，并完成 **A1～G 全部指定批次验收**（见 §8 最后一条续接记录与 07 计划表）。完整 IAM 功能未在所有部署形态验收：公网域名/CA、K8s、mTLS、Kafka broker、MySQL 业务 profile 与真实外部提供方仍按边界保留，后续扩展须建立独立验收记录。下文各批次接手与操作记录保留，当前实际续接点以 §8 最后一条记录与对应证据为准。

## 1. 新 session 的接手顺序

1. 阅读本文件，再读 [审查总览](00-OVERVIEW.md)、[07 分批实施计划](07-IMPLEMENTATION-PLAN.md) 和 [01 启动审查](01-STARTUP-TENANT-ADMISSION.md)。实施对应批次时，再读相关专题及 ADR。
2. 检查本机工作区、专用 SSH 和远端状态。以实际检查结果更新接手记录，不把交接时的状态当作永久事实。
3. 保留未提交文档、原始失败证据和远端配置；建立本轮分支与可比较的源码基线，再修改业务代码。
4. 从 A1 的真实生产装配回归用例开始：先复现，修复后在真实 PostgreSQL/Redis 下验证启动、冷加载和重载。
5. A1 验收完成后，按 07 继续 A2、共同持久模型及后续认证/授权/事件链路；每批更新问题状态、证据和本文件的续接记录。

用户偏好已明确：常规规则依据业界做法和现有决策自行判断，记录理由，不再逐条询问。必要的新选择应保留既定管理边界和验收约束。本交接只交付文档；实施由用户在新 session 发起。

文档导航：

| 接手场景 | 应读取的资料 |
|---|---|
| 了解全部缺陷、证据等级和当前状态 | [00 总览](00-OVERVIEW.md) |
| 连接、运行或恢复已有 ECS 环境 | [远端开发环境记录](../../REMOTE-DEV-ENV.md) |
| 决定批次、实施依赖、迁移和完成门禁 | [07 实施计划](07-IMPLEMENTATION-PLAN.md) |
| 定义账号/成员/授权术语 | [领域术语](../../../GLOSSARY.md) |
| 修改领域和安全规则 | [ADR-0001 起的决策记录](../../adr/0001-separate-account-and-organization-membership.md)，及本文件 §5 的按批次索引 |
| 最终运行配置及真实功能验收 | [06 部署验收](06-DEPLOYMENT-ACCEPTANCE.md) |
| 查历史实现过程 | [旧 HANDOFF](../2026-11-29/HANDOFF.md)、[11-29 原审查](../2026-11-29/ARCHITECTURE-IMPLEMENTATION-REVIEW-2026-11-29.md) |
| 查已落地模块的设计稿 | [归档设计稿目录](../../archive/design/)、[ADR 决策记录](../../adr/) |

旧 HANDOFF/AUDIT-GAPS 中的“已完成”、旧数据库版本、默认全局登出和同源登出回调等描述属于早期记录。当前目标规则以新 ADR/审查报告为准，当前行为以代码和真实执行证据为准。原历史证据保留，不改写成新一轮通过。

`docs/` 分层约定：顶层只放当前在用的入口（本文件、`ARCHITECTURE.md`、`REMOTE-DEV-ENV.md`、`OIDC-C1-CONTRACT.md`）；`adr/` 为生效决策；`reviews/` 为当前轮审查与证据；`design/` 曾为已落地模块的设计稿，2026-12-08 已清空并并入 `archive/design/`（历史设计依据，不是现状）；`archive/` 为已被取代的轮次记录，只读保留。总索引见 [docs/README.md](../../README.md)。

## 2. 首次接手检查

以下在本机执行：

~~~sh
cd /Users/C5406922/code/iam
git status --short
git rev-parse HEAD
ssh -F /Users/C5406922/.ssh/iam_ecs_dev.conf \
  -o BatchMode=yes -o ConnectTimeout=15 iam-dev-ecs
~~~

SSH 别名 iam-dev-ecs 使用 root 和目标 IP。专用私钥位于 /Users/C5406922/.ssh/iam_ecs_dev_ed25519，配置位于 /Users/C5406922/.ssh/iam_ecs_dev.conf。此配置在本机可用；另一个客户端需要配置自己的获准 SSH 身份。

**账号边界**：本机阿里云 CLI 属于另一个账号，本环境不使用它。先使用现有专用 SSH；连接故障先检查本机密钥、网络和目标主机，不通过该 CLI 修改实例或安全组。本机 .env 含 OS 登录凭据，不打印、不上传；远端生成凭据仅从受限配置文件供进程读取。

进入远端后：

~~~sh
/opt/iam-dev/bin/iam-dev ps
test -d /opt/iam-dev/repo
test -x /opt/iam-dev/bin/iam-dev
/opt/iam-dev/bin/iam-dev shell
# 以下在已加载工具链及运行配置的 shell 执行
go version
node --version
pnpm --version
git -C /opt/iam-dev/repo status --short
~~~

交接时最后一条 Git 命令预期提示这里不是 Git 仓库：远端只是源码快照。后续若初始化过 Git，应记录其新的状态。shell 会加载凭据，检查工具时只打印版本和必要状态，避免输出完整环境变量。

接手完成条件：确认本机当前提交/修改清单、SSH 可用、远端目录和工具可用、三个基础服务健康，并记录业务进程是否运行。2026-11-30 本次复核：基础服务健康，auth/admin/worker 进程未运行，原始 auth-startup.log 仍含已知失败。

## 3. 开发环境：已搭建内容与使用方式

### 3.1 目录和实际基线

本机不承担 Docker/Redis/RabbitMQ 验证。建议本机编辑及使用代码索引，ECS 构建、迁移和运行真实依赖测试；本机 Git 作为源码真相源。

| 项目 | 已有配置 |
|---|---|
| ECS 系统/资源 | Alibaba Cloud Linux 3，x86_64，4 核，约 8 GB 内存，40 GB 磁盘 |
| Docker / Compose | 26.1.3 / 2.27.0，服务器预装 |
| Go / Node / pnpm | 1.27.3 / 24.11.1 / 11.22.0，位于 /opt/iam-dev/tools |
| PostgreSQL | 16.16，回环 5432，开发库 iam、验证库 iam_verify |
| Redis | 7.4.12，回环 6379 |
| RabbitMQ | 实际 3.9.11，回环 5672，管理端回环 15672 |
| MySQL / Kafka | MySQL 8 profile 已配置但未启动验证；Kafka 未安装 |
| 源码 | /opt/iam-dev/repo，未包含本机 .git、索引、缓存和 .env |
| 基础服务定义 | /opt/iam-dev/compose.yml，Compose 项目 iam-dev |
| 工具与操作入口 | /opt/iam-dev/bin/iam-dev、migrate.sh、verify-builds.sh |
| 工具链配置 | /opt/iam-dev/config/toolchain.sh，独立 PATH、Go 模块/构建缓存 |
| 凭据与应用配置 | /opt/iam-dev/config/services.env、runtime.env，权限 0600 |
| 种子及临时密码 | /opt/iam-dev/config/seed.dev.json、bootstrap-admin-password，权限 0600 |
| 日志 | /opt/iam-dev/logs |

镜像摘要、下载镜像、完整版本和原有验证日志清单见 REMOTE-DEV-ENV。RabbitMQ 的 floating tag 拉到旧版这一事实已记录；在正式部署批次固定受维护版本与摘要并重新验兼容性，不能把升级后的环境记作原基线。

### 3.2 启动依赖、构建和前台运行

以下在远端执行：

~~~sh
/opt/iam-dev/bin/iam-dev up
/opt/iam-dev/bin/iam-dev ps
/opt/iam-dev/bin/iam-dev build
~~~

已有工具链和依赖可复用。如依赖需要恢复，在 iam-dev shell 内执行 Go 工作区同步及 pnpm frozen-lockfile 安装；按实际锁文件和工具版本处理，不随意更新版本。构建结果为 /opt/iam-dev/bin/auth-service、admin-apiserver、worker。

各进程分别在独立 SSH 会话以前台运行：

~~~sh
/opt/iam-dev/bin/iam-dev admin
/opt/iam-dev/bin/iam-dev worker
/opt/iam-dev/bin/iam-dev auth
/opt/iam-dev/bin/iam-dev pages
/opt/iam-dev/bin/iam-dev console
~~~

端口：auth HTTP 8080，admin HTTP 8081，auth gRPC 18090，pages 5173，console 5174，均以回环开发配置运行。当前 auth 会在预热阶段退出；先修 A1，再尝试完整登录。admin 引导种子为 t-bootstrap/admin，现有种子不是新独立平台模型的完成证明。

浏览器访问从本机建立隧道：

~~~sh
ssh -F /Users/C5406922/.ssh/iam_ecs_dev.conf -o BatchMode=yes \
  -o ExitOnForwardFailure=yes -N \
  -L 8080:127.0.0.1:8080 -L 8081:127.0.0.1:8081 \
  -L 5173:127.0.0.1:5173 -L 5174:127.0.0.1:5174 iam-dev-ecs
~~~

随后访问 http://localhost:5174/。issuer、回调、页面 URL、Passkey RPID/Origin 使用一致的 localhost 配置；HTTP 是开发例外，生产 HTTPS/Cookie/代理配置按专题 06 另验。

停止某个前台应用使用其会话中的 Ctrl-C。停止基础服务并保留命名卷：

~~~sh
/opt/iam-dev/bin/iam-dev stop
~~~

### 3.3 迁移、验证库和恢复

开发库已执行全部 **14 份 PostgreSQL up 迁移**并应用种子；MySQL 基线为 **15 份**。PostgreSQL 原本没有独立 000013 文件，编号差异不需要补造。

~~~sh
/opt/iam-dev/bin/iam-dev migrate
~~~

现有 migrate.sh 在 PostgreSQL 容器内读取 /migrations，并将每份 SQL 和 schema_migrations 版本记录同事务提交。它仅迁移开发库 iam。iam_verify 是初始化后复制的测试库，新增迁移不会自动同步；实施新 schema 时对两个库分别应用和核对。MySQL 需独立演练，部分现有 E2E 固定 PostgreSQL，不能只换 DSN 就宣称双库验证。

重启服务器后的恢复顺序：检查 /opt/iam-dev 的配置/工具/数据卷 → 启动 Docker → iam-dev up → 核对迁移记录 → 构建 → 分别启动应用 → 隧道访问。沿用已有凭据和数据，保留原日志。该服务器只有开发数据，仍应在破坏性迁移前备份到受限目录并验证恢复；不要使用 compose down -v 清除现有命名卷。

若整个 /opt/iam-dev 丢失，需要按 REMOTE-DEV-ENV 重新准备工具、隔离 Compose 和配置，生成新的开发凭据，恢复/迁移数据库并重新种子。bin/config 的环境辅助文件目前位于远端，不由仓库恢复；应从现有机的受限备份恢复或重新生成，不能认为 git checkout 可重建全部环境。

## 4. 源码管理、同步与证据保存

**当前状态（2026-12-01 F2 完成后复核）**：本机在 `implementation/2026-11-30` 分支，D1 业务/测试与真库修正提交为 `3982147`、`38b8db2`、`980f6a5`、`b8e560f`、`9ead069`、`3e144a7`、`8198cbb`、`f54e314`，D1 契约/证据/续接为 `77ef1a3`；D2 业务与夹具修正提交为 `389a905`、`58b7beb`、`c88f264`、`1b18c43`，契约/证据/续接为 `c510a47`、`7e3ceda`；E1 业务/测试/真库修正提交为 `7e5b115`、`33c5c78`、`3e256b2`、`a7d008f`、`d892b78`、`a7983b5`，本轮契约/证据/续接另行提交；F1 提交 `2178db2`～`503db16`、文档 `572a8d5`；F2 提交 `9d94cdc`、`d35b705`、`dca3b20`、`837f193`、`3889a3a`、`0ac2e92`、`8a2e538`；G 提交 `d1fbe6e`、`42e3f19`，契约/证据/续接另行提交。交接时的文档、ADR、审查报告、远端环境记录和本文件均已提交。`.codegraph`、`.ignore`、`graft`、`.workbuddy-ai` 仍为未跟踪项目，保留，不要提交；本轮另有 `.gitignore` 中 `graft/` 忽略规则的未提交改动，非 F2 业务内容，未纳入 F2 提交。

交接时（11-30 首次接手）的状态是：HEAD 为审查基线 `3a67f5d`，`docs/ARCHITECTURE.md` 与旧 `docs/HANDOFF.md` 有未提交修改，其余文档尚未提交。该状态已被上面的复核结果取代，保留仅作追溯。

本轮分支与基线已建立，可直接从 A1 的实施步骤开始，不必重复“先保存文档基线”的动作。不要把整个工作区 `git add` 提交；未跟踪的索引与缓存目录不进入仓库。

本机作为源码真相源时，远端仅构建和运行。每批同步前检查远端是否有独立改动，确保其已保留。同步已确认的提交和目录，配置/数据放在 /opt/iam-dev/config 与命名卷中，继续保留远端 .env.local。以下是 A1 候选目录同步示例，在本机执行；根据实际修改文件调整所选目录：

~~~sh
git archive --format=tar HEAD apps/auth-service packages/go |
  ssh -F /Users/C5406922/.ssh/iam_ecs_dev.conf -o BatchMode=yes \
    -o ConnectTimeout=15 iam-dev-ecs 'tar -xf - -C /opt/iam-dev/repo'
~~~

此方式只包含已提交文件；未提交修改不会到远端，删除文件也不会自动删除远端旧文件。删除/重命名须按明确清单处理。同步后对本批源码与生成文件逐项比较 SHA-256，记录提交和清单，再重新 build；旧二进制不会自动跟随源码更新。不要把本机 .env、私钥、.git、索引、graft、node_modules 或私有缓存打包上传。

若选择直接在远端编辑，应先建立其独立 Git 基线和分支，保留配置与生成文件，逐批将正式补丁/提交取回本机；避免两个工作区同时修改同一批代码而失去真相源。远端当前没有 CodeGraph 索引。

代码定位遵循用户提供的规则：仓库根目录存在 .codegraph 时，先使用 codegraph_explore MCP 或 codegraph explore，再按需 rg/读源码；没有索引的目录直接使用 rg，索引创建由用户决定。

复跑前保留原始失败证据。iam-dev verify 会覆盖 /opt/iam-dev/logs 下同名检查日志和 build-status.txt；新的每批证据建议保存到 /opt/iam-dev/logs/implementation/<批次-时间>/，将脱敏后的结论与必要复现材料写入仓库 docs/archive/2026-11-30/evidence/。源码摘要、配置差异、夹具、完整命令、退出码、实际结果与跳过原因都需可追踪；凭据留在受限目录。

## 5. 已确定的规则与按批次资料

以下为决策导航，详细边界及用例以链接中的 ADR/专题为准：

| 批次/领域 | 必须维持的约束 | 详细规则 |
|---|---|---|
| B1、D：账号与成员 | 一租户一共享账号，多组织独立成员；暂停保留且停止来源权限，移出结束生命周期，重入重新授权；无组织不自动停用；HR/租户管理员建号分配，组织管理员管理已有成员 | [ADR-0001](../../adr/0001-separate-account-and-organization-membership.md)、[专题 02](02-AUTHORIZATION-DATA-SCOPE.md) |
| D：成员视图 | 组织管理员可看范围内成员完整手机号/邮箱及已确认基本字段；范围外关系/数量隐藏；全局安全、登录及角色信息按对应权限投影；共享资料与组织职务分开修改 | 专题 02 |
| B2、D：平台与委派 | 独立平台身份/授权；操作者身份域与目标租户分别处理；目录委派与业务使用权限分开；本人授予也受同样目录/范围校验 | [ADR-0002](../../adr/0002-independent-platform-administration.md)、[ADR-0003](../../adr/0003-controlled-role-delegation.md) |
| B3、D、F：收回与提交 | 收回成功后新授权立即使用当前权威状态；状态无法确认 503；主库版本/一致快照，同事务数据、版本、必要事件/outbox，worker relay 幂等交付 | [ADR-0004](../../adr/0004-authoritative-permission-revocation.md)、[ADR-0011](../../adr/0011-transactional-events-and-authoritative-policy.md)、[专题 05](05-AUDIT-MQ-CONSISTENCY.md) |
| C3：凭据与撤销 | 持久 credential_version；旧 code/refresh 不能补最新版本；当前浏览器、全局、family 和单 Token 明确范围；同次刷新可在 30 秒内回取同组已提交结果，重检撤销 | [ADR-0005](../../adr/0005-persistent-credential-generation.md)、[ADR-0006](../../adr/0006-explicit-revocation-scopes.md)、[ADR-0007](../../adr/0007-refresh-commit-and-result-recovery.md) |
| C2：认证与 MFA | 统一真实方法/因子/时间/代际上下文；密码+TOTP、密码+安全密钥、本次 UV 的独立 Passkey；强制首登受限绑定，恢复码受限恢复；128 位单次恢复码，因子独立生命周期；平台域默认强制 MFA | [ADR-0008](../../adr/0008-unified-authentication-context.md)、[ADR-0009](../../adr/0009-mfa-authenticator-and-recovery-lifecycle.md)、[专题 03](03-AUTHENTICATION-CREDENTIAL-LIFECYCLE.md) |
| C4：外部身份 | 稳定来源/subject 明确绑定；禁止默认邮箱隐式合并；JIT 默认关闭，开启不自动组织/角色授权；外部保证映射受控 | [ADR-0010](../../adr/0010-explicit-federated-identity-linking.md)、专题 03 |
| C1、E：协议/管理 | 标准顶层响应、PKCE S256、用途/audience/client 与登记回调校验；原 nonce 已写入，仍需 RP 验证；登出修复与 Back-Channel 分开；建号/分配事务、幂等及激活链路 | [专题 04](04-OIDC-ADMIN-LINKS.md) |
| G：部署 | host-only Cookie、明确外部 HTTPS/可信代理/CORS；认证的服务调用；实际 UI/存储/认证/事件完整闭环，模拟和真实提供方分别验收 | 专题 06 |

首期完整依赖 profile 为 PostgreSQL+Redis+RabbitMQ；保留 MySQL/Kafka 的独立修复与验收义务。上述项目默认值与标准最低要求分别记录，不把所有选择描述成标准强制。

## 6. 第一批 A1：立即可执行的实施步骤

已知原始失败：

~~~text
policy snapshot warmup failed
warm up tenant t-bootstrap: db: tenant context missing
~~~

证据位于 /opt/iam-dev/logs/auth-startup.log，原始启动退出码 1。问题是快照方法接收 tenantID，而下层 QueryTenant 仍要求 context 中存在同一个租户；启动、RPC、定时、消息调用未统一满足此要求。详细源证据在专题 01。

1. **复现并保留失败**：在已有种子/真实依赖下构建当前基线，用限时启动或独立前台会话确认同样错误，保存真实退出码；不替换为临时 overlay。完成条件：失败与源码基线及实际 DB 种子可关联。
2. **定位所有入口**：优先查询 Snapshot.WarmUp、EnsureLoaded、Check、RolesFor、ReconcileOnce、HandlePolicyEvent、GormSource、ValidateToken/Authorize，以及 auth main 的生产装配。检查启动、普通请求、过期重载、显式失效、消息和定时回调。完成条件：每条调用路径的租户可信来源及 context 绑定点明确。
3. **回归用例和正式修复**：统一在可信编排边界建立 tenant context；缺失且来源可信时绑定、相同则复用、不同则拒绝。保留 GormSource/QueryTenant 的隔离防线。完成条件：三种 context 情况与真实生产构造顺序均有覆盖，失败用例经修复转为通过。
4. **远端验证**：同步本批源码、核对摘要并重新 build；验证原始正式二进制有种子可启动、HTTP/gRPC 就绪、普通角色冷加载、TTL 重载、显式/MQ/定时失效以及冲突租户拒绝。普通角色需要真实策略夹具，不能全程依赖 superadmin 绕过加载。完成条件：本批指定用例无跳过，所有失败可归因。
5. **交付本批**：提交可审阅改动，记录问题 P0-01 的修复与验收范围、命令/夹具/证据和下一个批次。完成条件：正式生产入口和重载均有证据，状态准确；A1 通过不意味着 MFA、OIDC、组织范围或整体 IAM 已完成。

A1 后按 07 推进：A2 准入/错误/限流 → B1～B3 共同持久模型 → C1～C4 认证/协议/撤销/联邦 → D1/D2 组织范围与委派 → E1/E2 管理操作/登出 → F1/F2 可靠事件/审计 → G 最终部署验收。读取顺序 01～06 与实施依赖不同；跨报告模型先统一，避免互相等待后以跳过来标记完成。

## 7. 测试入口与完成标准

~~~sh
/opt/iam-dev/bin/iam-dev verify
cat /opt/iam-dev/logs/build-status.txt
/opt/iam-dev/bin/iam-dev mq-test
/opt/iam-dev/bin/iam-dev e2e
~~~

**verify 的重要限制**：verify-builds.sh 的 run_check 记录每项退出码后总是返回 0，最终输出也不汇总为非零退出。因此命令返回 0 不能表示检查全通过。逐项确认 build-status.txt 中所有检查的 exit=0，并检查其对应日志和实际 skip；记录这一行为，后续需要时改进环境辅助脚本。verify 没有加载 runtime.env，不自动变成完整真库测试，还会覆盖旧日志。

mq-test 使用真实 RabbitMQ；e2e 加载 runtime.env 后执行原有模块 E2E。已有构建、部分 PG/AMQP 和原有 WebAuthn/联邦/SCIM E2E 曾通过；它们不能替代独立 auth/admin/worker 进程、实际浏览器或真实外部 IdP 的验收。

按修改范围补充必要测试，跨服务/安全状态使用真实依赖及故障用例。一次批次通过后按其边界交付；后续模型变更再复跑受影响用例。最终证据必须包含：正常业务、越权拒绝、撤销即时生效、故障恢复和第二次执行一致性；PG/MySQL、RabbitMQ/Kafka、模拟/真实提供方分别报告。

最少夹具：A、A1 子组织、B；A/B/多组织/无组织/暂停用户；普通组织管理员、租户资料/身份/成员分配管理员、目录委派主体及独立平台管理员；public/confidential RP、两设备、两个 auth 副本和可控故障。完整矩阵沿用专题 01～06 的稳定问题/用例编号。

## 8. 新 session 启动提示词与续接记录

可直接向新 session 发送：

~~~text
请先阅读 docs/archive/2026-11-30/IMPLEMENTATION-HANDOFF-2026-11-30.md。
按 docs/archive/2026-11-30/07-IMPLEMENTATION-PLAN.md 实施 IAM 修复，
从 A1 原始 auth 启动/冷加载的租户 context 问题开始，在已有 ECS 上验证。
本机源码为真相源，远端负责真实依赖构建/测试，保留已有配置和数据。
已确认规则和授权默认选择沿用 ADR，不再逐项询问常规规则。
每批完成后记录提交、测试证据、跳过项和准确状态，按依赖继续推进。
~~~

每个 session 结束时补一条续接记录，并同步最新文档；未通过的批次保持待实现/待验证。建议格式：

~~~text
接手/结束日期：
本机分支与提交，未提交修改：
远端同步提交/文件摘要，已构建二进制：
本批问题/用例编号与完成范围：
已执行命令、结果及证据目录：
迁移在 iam / iam_verify / MySQL 的实际状态：
正在运行的进程、故障开关及需恢复事项：
失败/跳过及原因：
新增决策及理由：
下一批与第一条待执行动作：
~~~

**当前续接点（2026-11-30 15:27 GMT+8）**

~~~text
接手/结束日期：2026-11-30 接手，同日完成 A1；本机 15:15–15:27 GMT+8。
本机分支与提交，未提交修改：implementation/2026-11-30；6de3d39 文档基线、ebc637c 接手记录、ee6853b A1 修复、7e7b41c 集成测试修正。未提交项仅 .codegraph/、.ignore、graft/ 工具与索引目录，原样保留。
远端同步提交/文件摘要，已构建二进制：同步 7e7b41c 的 10 个源码文件，逐项 SHA-256 与本机一致；同步前 8 个待覆盖文件与基线一致，无远端独立改动。/opt/iam-dev/bin/{auth-service,admin-apiserver,worker} 已重建（build 退出码 0）。
本批问题/用例编号与完成范围：P0-01 / A1。原始启动失败复现（退出码 1）→ 修复后正式二进制带种子启动（限时退出 124，HTTP 404 探测已监听、gRPC 可连接、日志有 policy snapshots warmed）；普通 viewer 真库夹具冷加载、GET 允许/DELETE 默认拒绝、冲突租户拒绝、TTL/显式/定时对账/MQ 事件重载均通过。报告 01 的 B01 及 B02/B03 的 context 部分完成；B04～B07 属 A2，未开始。
已执行命令、结果及证据目录：本机 make test 与 go vet 通过；远端 iam-dev build、iam-dev shell 下三项指定 go test、timeout 45 iam-dev auth 均通过。证据见 docs/archive/2026-11-30/evidence/A1-verification-7e7b41c.md，远端原始日志在 /opt/iam-dev/logs/implementation/{A1-baseline-20261130,A1-reproduce-20261130,A1-verify-ee6853b,A1-verify-7e7b41c}/。
迁移在 iam / iam_verify / MySQL 的实际状态：iam 与 iam_verify 各 14 条 PostgreSQL 迁移，版本集合一致；本批未新增 schema；MySQL profile 仍未启动/未验证。
正在运行的进程、故障开关及需恢复事项：基础服务容器 healthy；auth 已由 timeout 正常停止，admin/worker 未运行；无故障开关，无需恢复。测试夹具已在 iam_verify 清理，复查剩余 0。
失败/跳过及原因：首次远端集成运行暴露测试自身清理顺序与重载次数断言问题，已修正并复跑通过；指定用例无跳过。浏览器登录、真实 IdP、MySQL/Kafka、多副本和完整 E2E 非本批范围，未执行。
新增决策及理由：db.BindTenant 成为唯一租户绑定判定（缺失绑定、相同复用、冲突拒绝、系统豁免拒绝）；Snapshot 与 RPC 入口在可信边界绑定，GormSource/QueryTenant 隔离检查保留；GormStateReader 不再无条件覆盖 context。这样让启动、冷加载、重载与消息回调共享同一规则，不以删除隔离防线换取启动成功。
下一批与第一条待执行动作：A2 准入生命周期、错误码映射与限流装配。先读报告 01 的 §3～§5 和专题 06，按真实入口补租户不存在/停用、503 与 401 分离、限流在路由前装配的回归用例，再修改业务代码；不要以 A1 通过推断完整登录或组织隔离已成立。
~~~

**当前续接点（2026-11-30 16:30 GMT+8）**

~~~text
接手/结束日期：2026-11-30 接续，同日完成 A2；本机 16:07–16:30 GMT+8。
本机分支与提交，未提交修改：implementation/2026-11-30；A2 提交 d0112df（主体）、1c4a02a/00f06d3（限流测试 identity 修正）、6f0defd（gRPC listen/target 分离并移除旧变量兼容）。本轮文档更新尚未提交；未跟踪项仍为 .codegraph/、.ignore、.workbuddy-ai/、graft/，原样保留。
远端同步提交/文件摘要，已构建二进制：最终 37 个变更文件逐项 SHA-256 与 6f0defd 一致；同步前与基线一致，无远端独立改动。/opt/iam-dev/bin/{auth-service,admin-apiserver,worker} 已重建（build 退出码 0）。远端 runtime.env 已移除 AUTH_GRPC_ADDR，写入 AUTH_GRPC_LISTEN_ADDR / AUTH_GRPC_TARGET。
本批问题/用例编号与完成范围：P1-03、P1-08、N11 与 06 配置分离。正式二进制带种子启动，HTTP/gRPC 就绪；停用租户 login 返回 403 TENANT_DISABLED；正式 login 默认阈值 10，第 11 次请求 429；真库/真 Redis 下生命周期、删除权威拒绝、路由限流注册、共享计数、401/403/503 映射、GetSession Redis 故障、状态变更版本递增均通过。报告 01 的 B04～B07 在本批边界内完成；平台治理目标租户的独立身份域校验留待 B2/D2。
已执行命令、结果及证据目录：本机 make test 与 go vet 通过；远端 iam-dev build、五组指定 go test（退出码均 0）、timeout 启动与 HTTP/RPC 探测通过。证据见 docs/archive/2026-11-30/evidence/A2-verification-6f0defd.md，远端原始日志在 /opt/iam-dev/logs/implementation/A2-verify-00f06d3/。
迁移在 iam / iam_verify / MySQL 的实际状态：iam 与 iam_verify 各 14 条 PostgreSQL 迁移；本批未新增 schema；MySQL profile 仍未启动/未验证。A2 租户夹具在两库剩余 0。
正在运行的进程、故障开关及需恢复事项：基础服务容器 healthy；auth 已由 timeout 正常停止，admin/worker 未运行；无故障开关，无需恢复。
失败/跳过及原因：限流集成测试首次因 X-Forwarded-For 非合法 IP/identity 冲突误判，已改为合法测试 IP 并清理同 key 后复跑通过；指定用例最终无跳过。浏览器登录、真实 IdP、MySQL/Kafka、多进程双副本、完整 E2E 与平台治理目标租户场景非本批范围。
新增决策及理由：生命周期状态与版本在同一次权威变更中生效；不存在/删除/停用不再回退默认配置，也不被新鲜缓存掩盖。限流器成为路由构造必需依赖，生产不再有 SetLimiter 时序缺口。AUTH_GRPC_LISTEN_ADDR 与 AUTH_GRPC_TARGET 分离，开发阶段不保留旧名兼容，避免同一变量两种语义。
下一批与第一条待执行动作：B1 共同持久模型（账号状态与 credential_version、认证器/恢复批次、成员生命周期/ID、主组织关联迁移）。先读 ADR-0001/0005/0009 与报告 02/03，按 PG/MySQL 分别演练迁移，再修改业务代码；不要以 A2 通过推断 MFA、OIDC 或组织隔离已成立。
~~~

**当前续接点（2026-11-30 19:19 GMT+8）**

~~~text
接手/结束日期：2026-11-30 接续，完成 B1 指定模型及生产装配验收。
本机分支与提交：implementation/2026-11-30；接手 8ea2299，业务提交 f27860e。本条续接及 B1 证据单独提交；工具/索引未跟踪项原样保留。
远端同步与二进制：67 个代码/SQL/配置示例/测试文件逐项 SHA-256 一致；同步校验包括已确认的本轮候选，未发现其他独立改动。三个正式二进制重建退出码 0。
本批完成范围：credential_version 与持久数据同提交；账号/MFA 要求与因子状态分开；原代际贯穿挑战/session/code/JWT/refresh，旧凭据拒绝且不能补新代际；加密 TOTP、认证器状态、128 位 10 个恢复码与持久单次消费；成员 ID/状态/历史/主成员关联、来源授权撤销/到期及重载过滤，重入不复活旧绑定。
验证与证据：本机 make test、受影响模块 go vet 通过；PG/MySQL 各 7 个指定真库测试通过、无跳过，核心矩阵第二次执行通过；两库 SQL 升级/回填/失败恢复/重复执行/空库初始化通过。A1 真库回归 1 个、A2 指定回归 32 个、真实 PG/Redis 虚拟 Passkey 1 个均通过。正式 auth SSO/authorize/token/userinfo/refresh 通过且 cv 沿用原认证；旧 session 返回 login_required，gRPC health SERVING。详见 B1-verification-f27860e.md 与 B1-source-manifest.json。
远端日志：/opt/iam-dev/logs/implementation/B1-20261130T083758Z/，含 final-migrations/、两库 model-tests-{final-1,final-2,delivery}.log、回归、最终构建/摘要、正式启动/HTTP 及清理日志。
迁移状态：新增 000016_identity_lifecycles；iam、iam_verify 与 PG 独立验证库各 15 条迁移（不补造原缺 000013）；MySQL 8.0.27 的 iam_b1_migration 验证库 16 条，MySQL iam 业务 profile 未接线。
备份/恢复：/opt/iam-dev/backups/B1-20261130T083758Z/，两库 dump、原配置、A2 二进制和新增 MFA 配置副本保留，恢复演练通过。Down 拒绝删除安全模型，使用已验证备份恢复。MFA_ENCRYPTION_KEY 必须为 32 个随机字节的标准 Base64；远端在受限 runtime.env 配置，不打印、不上传。
结束状态：auth 由 timeout 正常停止，退出码 124；admin/worker 未运行，无故障开关。PG/Redis/RabbitMQ/MySQL 四项基础服务运行；B1 和 u_webauthn_e2e 夹具剩余 0。
失败修正：MySQL if 函数抑制 errexit 的验证脚本已改为显式返回码并复验；MFA 旧夹具改为独立要求/首码确认；SQL 形状替身被真库事务行为测试替代；烟测脚本适配 Python 3.6 并修正 Go workspace cwd，复跑通过。
未完成边界：统一方法/保证、强制首登及恢复受限事务仍 C2；实际全局下线持久代际、撤销范围、刷新条件提交/回取/幂等仍 C3/B3。旧快照即时收回及平台/委派/数据范围仍 B2/B3/D。标准 RP/真实浏览器/真实 IdP/Kafka/Back-Channel/完整 UI 和部署继续按后续批次验收。
下一批与第一条动作：B2 普通角色作用域/目录/来源、独立平台域/账号/授权及资源范围模型。先读 ADR-0002/0003 和专题 02，核对旧 roles/role_bindings 与业务 superadmin 种子，再设计两库迁移及受控平台初始化；保留 B1 成员 ID、撤销/到期与原代际规则，不将普通同名角色提升为平台身份。
~~~


**当前续接点（2026-11-30 20:27 GMT+8）**

~~~text
接手/结束日期：2026-11-30 接续，完成 B2 指定模型与正式进程验收。
本机分支与提交：implementation/2026-11-30；接手 005fcb3，主体 f7f7c44，正式进程测试 13d257a。本条续接/验收记录另行提交；工具/索引未跟踪项原样保留。
远端同步与二进制：45 个变更文件 SHA-256 与本机一致；同步前保留原远端 rbac go.mod/go.sum 工具生成差异和源码备份。auth/admin/worker 与独立 platform-bootstrap 构建退出码 0。
本批完成范围：角色作用域独立于定义归属；后端验证 binding 来源及角色/成员作用域；成对角色目录及完整范围；独立平台域/账号/当前授权，普通 superadmin 名称不再产生平台能力；RPC/admin/SDK 保留真实身份域和获准目标，指定目标不扩成全平台，停用目标允许恢复治理。
验证与证据：本机 make test、受影响 go vet 通过；PG/MySQL 各 11 个 B1/B2 模型/接口用例执行两次通过、无跳过；两库升级/回填/故障恢复/重复/空库通过。A1 回归及 A2 六组回归通过；console typecheck、29 tests 通过。正式 auth/admin HTTP/gRPC 就绪及授权矩阵两次通过。详见 B2-verification-13d257a.md、B2-source-manifest.json。
远端日志：/opt/iam-dev/logs/implementation/B2-20261130/，含 final-migrations/、models-final-1/2、构建、bootstrap、正式进程及 production-tests-first/second、A1/A2/console 日志。
迁移状态：新增 000017_authorization_scopes。iam/iam_verify/PG iam_b2_migration 各 16 条迁移；MySQL iam_b2_migration 17 条。MySQL iam 未接线业务 profile；旧 B1 验证库不冒充本批数据库。
初始化/恢复：备份 /opt/iam-dev/backups/B2-20261130/；B1 iam_verify dump 恢复至独立 iam_b2_backup_restore（15 条迁移）。操作员命令新建 p-platform/platform-control、p-platform-admin/platform-admin；密码只在远端 config/platform-admin-password 及备份（0600），第二次 bootstrap 拒绝。平台默认 MFA、关闭注册/password grant，账号尚无认证器；完整首登属于 C2。
保守迁移：role_scope_migration_decisions 仅接受操作员对明确 tenant/role ID 的事先决定，空组织字段不证明 tenant 权限；实际两库无批准映射。原业务 bootstrap superadmin 来源不明绑定已撤销、历史保留，没有转换为平台身份。
结束状态：四项基础容器 healthy；auth/admin 正常 SIGINT 停止，worker 未运行，无故障开关。测试数据清理，仅 iam 保留新平台 root 账号和 1 份有效 grant。
失败修正：shell 函数语法、GORM statement 继承旧 tenant WHERE 已修正；旧 superadmin 绕过测试改为普通权限/拒绝用例；protobuf 使用原 v1.36.10。指定矩阵最终无跳过。
未完成边界：目录发布/grant/revoke 动作端点编排仍 D2；组织列表/总数/字段及资源解析仍 D1；普通缓存即时收回、一致快照/UoW/outbox 仍 B3。正式授权采用生产密钥/当前 cv 签名测试凭据，未冒充平台 MFA 登录、标准 RP、真实浏览器或完整 IAM 验收。
下一批与第一条动作：B3。读 ADR-0004/0011 与专题 05，在真实 PG/MySQL 补数据/版本/事件同事务、失败回滚及旧快照收回回归，然后实现 Unit of Work 与一致快照；保留 B1 cv、B2 平台来源及动作/范围配对。
~~~


**当前续接点（2026-11-30 21:06 GMT+8）**

~~~text
接手/结束日期：2026-11-30 接续，完成 B3 指定共同模型、事务提交及权威授权验收。
本机分支与提交：implementation/2026-11-30；接手 2fee346，业务提交 c091605。本条续接/证据另行提交；既有工具与索引未跟踪项保留。
远端同步与二进制：46 个代码/SQL/测试/脚本文件 SHA-256 一致，3 个旧 policychange 文件按清单删除；覆盖前源码、配置与 B2 二进制备份保留。auth/admin/worker 最终重新构建退出码 0。
本批完成范围：主库权威版本、业务 UoW、outbox、operation_records；数据/版本/必要事件/收据同提交、嵌套事务与最终版本；组织 Move 整体回滚及 Create/Move HTTP 同次重试回取；每次授权版本校验、repeatable-read 一致快照，RBAC/ABAC/角色/RPC 版本同一决策来源；来源收回不依赖 MQ/TTL、保留其他来源，状态/加载失败 503。
验证与证据：本机 make test、受影响 go vet、diff --check 通过；PG/MySQL 各 15 个指定顶层用例两次通过无跳过；两库升级/晚期故障恢复/重复/空库通过；A1/A2 六组回归通过。两个正式 auth（8080/8082，18090/18091）与正式 admin（8081）两次通过：TTL/对账 3600 秒、所有测试 outbox 未发布，逐副本即时拒绝旧权限，HTTP 原结果恢复/版本不重复。见 B3-verification-c091605.md、B3-source-manifest.json。
远端日志：/opt/iam-dev/logs/implementation/B3-20261130/；accepted-1/2 为最终模型矩阵，production-verified-first/second 为最终正式进程；migrations/、regressions.py、final-state.json、delivery-sha256.json、process-exits.log 保存。
迁移状态：新增 000018_transactional_policy；PG iam/iam_verify/iam_b3_migration 各 17 条；MySQL iam_b3_migration 18 条。PG 缺 000013 不补造；MySQL iam 业务 profile 未接线。
备份/恢复：/opt/iam-dev/backups/B3-20261130/；B2 iam_verify dump 恢复到 iam_b3_backup_restore，16 条迁移，恢复通过。Down 拒绝删除持久安全事实。运行配置/凭据保持原样，测试覆盖仅进程环境。
结束状态：四项基础服务 healthy；auth 两副本/admin 正常 TERM 退出码 0，worker 未运行；无故障开关。测试租户/outbox/operation 清理，原平台 root 与 grant 保留。
失败修正：PG CONCAT 参数类型与 MySQL substring、平台事务重复 Store 身份、远端缺 rg 的验证脚本，以及同步检查误判本 session 已同步回归文件均已修正/复验；原始失败证据保留，最终指定矩阵无跳过。
未完成边界：worker relay/confirms/广播/重试/DLQ/完整审计与投递仍 F1/F2；共享收据不代表所有改密/MFA/建号/分配端点幂等或 Redis/DB 签发恢复完成（C2/C3/E1）。正式凭据为生产密钥/当前 cv 的签名测试凭据，不冒充 MFA、标准 RP、真实浏览器或完整 IAM 验收；D1/D2 完整范围与委派仍待实现。
下一批与第一条动作：C1。读专题 04，补独立 RP 与标准顶层响应/client/用途/audience/PKCE/精确回调/nonce/state 用例再修协议；F1 后续从本批 outbox 的 worker relay 接线及可靠交付开始。
~~~

**当前续接点（2026-12-01，GMT+8）**

~~~text
接手/结束日期：2026-11-30 开始 C1，2026-12-01 用户续接后完成指定协议验收。
本机分支与提交：implementation/2026-11-30；接手 3074708，业务提交 03e2fff。本条续接、契约和证据另行提交；既有 .codegraph/.ignore/.workbuddy-ai/graft 工具项保留。
远端同步与二进制：52 个代码/测试/SQL/脚本文件逐项 SHA-256 一致；原源码、配置、B3 二进制及数据库 dump 保存在 /opt/iam-dev/backups/C1-20261130/。auth/admin/worker 最终重新构建退出码 0。
本批完成范围：标准顶层 Discovery/Token/Userinfo 与 OAuth 错误；固定 /t/{tenantID} issuer；完整 client 登记/类型/basic 认证/grant/scope/resource/状态/回调；PKCE S256；Access/ID 用途与目标区分；nonce/state 编码与 RP 校验；当前 Userinfo 投影；原授权 scope/resource/回调贯穿 refresh。缺失旧事实不补造，错误 client/policy 在消费前拒绝。
验证与证据：make test、受影响 Go vet、diff --check 通过；JS 23/React 39/console 29 tests 及四个前端包类型检查通过；PG/MySQL 指定模型/协议/原代际矩阵各两次无跳过。两个正式 auth 和正式 admin 两次通过独立 public/confidential RP 与 B3 回归；实际密码/SSO/code/userinfo/refresh、ID/错 audience/client/secret/PKCE 拒绝、两个回调、特殊 state、当前 scope/grant/resource/回调缩减和停用 client 均有证据。联邦适配器的签名模拟 IdP + PG/Redis E2E、错 nonce/缺 ID/主体不一致、A2 真实 Redis 小限额矩阵均两次通过。见 C1-verification.md、C1-source-manifest.json、C1-final-state.json、docs/contracts/OIDC-C1-CONTRACT.md。
远端日志：/opt/iam-dev/logs/implementation/C1-20261130/；models-03e2fff/、production-accepted/、federation-accepted.log、a2-limiter-regression.log、migrations/、build-accepted.log、final-state.json。原始 fixture/查询断言/限额失败目录保留。
迁移状态：新增 000019_oidc_client_policy；PG iam/iam_verify/iam_c1_migration 各 18 条，MySQL iam_c1_migration 19 条。两库升级/晚期故障恢复/重复/直接 SQL 重放/空库通过；PG 原 iam_verify dump 恢复到 iam_c1_backup_restore，17 条。MySQL iam 业务 profile 仍未接线。
配置与清理：runtime.env/凭据保持原样。正式 C1 密集矩阵仅进程覆盖 login/token=1000、TTL/对账=3600；A2 限额 2 和共享计数单独验证。四基础容器 healthy，两个 auth/admin 正常 TERM 退出 0，worker 未启动；测试 SQL/Redis namespace 剩余 0，原平台 root 与 1 份 grant 保留，无故障开关。
失败修正：SQL fixture 补合法 allowed_origins；第二回调断言按自身登记 query 校验；密集 authorize 共用 login 桶引起 429 后改为明确测试限额覆盖并复跑 A2；同步审计区分最后实际交付与待交付 manifest。最终指定矩阵均通过。
未完成边界：统一认证保证/首登/受限恢复仍 C2，刷新条件提交/30 秒回取和撤销范围仍 C3，明确外部身份绑定仍 C4。联邦验收为签名模拟 IdP，不冒充真实外部 IdP。完整管理 UI/应用 CRUD、组织范围/委派、精确 logout/Back-Channel、relay/审计与部署仍 D～G；B3 静态签名平台测试不冒充平台 MFA 登录。
下一批与第一条动作：C2。先读 ADR-0008/0009 与专题 03，从真实方法/因子/认证时间/代际上下文、非 SSO 本次事务、首登强制绑定、恢复受限状态和旧 SSO 保证补回归；沿用已定规则，不再逐项询问常规选择。
~~~


**当前续接点（2026-12-01 09:55 GMT+8）**

~~~text
接手/结束日期：2026-12-01 接手并完成 C2 指定实施与验收；本机 09:17–09:55 GMT+8。
本机分支与提交：implementation/2026-11-30；接手 acd5e96，业务/测试 8198349、194e547、ca9c723、49738e5，本条续接与 C2 证据/契约另行提交。工具与索引未跟踪项原样保留。
远端同步/文件摘要，已构建二进制：C2 主体 37 文件 SHA-256 逐项一致（同步前 28 个已存在文件与 acd5e96 基线一致，无独立改动），3 个后续测试提交单独同步；旧源码、二进制与 iam_verify dump 在 /opt/iam-dev/backups/C2-20261201/。auth-service/admin-apiserver/worker 重建退出码 0，摘要见 C2-20261201/binaries.sha256。
本批问题/用例编号与完成范围：P1-06/C01/C38（非 SSO 一次性授权事务）、P1-07/C02/C03/C41/C42（受限首登绑定、真实因子选择、恢复码受限重绑）、N04/C04/C35 会话侧（策略升级后旧弱保证会话不得换码）、N12、N19/C45（同次验证结果可恢复）、C32/C33/C34/C36/C37/C39/C40。服务端契约见 docs/archive/2026-11-30/C2-AUTH-CONTRACT.md。
已执行命令、结果及证据目录：本机 make test、全仓 go vet、git diff --check 通过；远端真实 PG/Redis 下 TestC2RealDependencies 两次 PASS，auth-service 全量 go test ./... -count=1 全部 20 包 PASS；正式 auth 二进制 HTTP 200、gRPC health SERVING、限时退出 124。证据见 docs/archive/2026-11-30/evidence/C2-verification.md，原始日志在 /opt/iam-dev/logs/implementation/C2-20261201/。
迁移在 iam / iam_verify / MySQL 的实际状态：iam 与 iam_verify 各 18 条 PostgreSQL 迁移，本批未新增 schema；MySQL profile 仍未接线/未验证。b1_* 夹具租户/用户/应用/认证器剩余 0。
正在运行的进程、故障开关及需恢复事项：auth 由 timeout 正常停止，无 8080/18090 监听；admin/worker 未运行；Redis 测试键（sso/sso-user/challenge/refresh）已清理为 0；无故障开关。
失败/跳过及原因：真库用例首次因 App JSON 列缺 [] 默认值修正；真库全量套件首次因 B1 旧用例以 nil auth/sessionIss 装配、C2 确认后重签会话而 503，按新契约补齐依赖后通过；本机两条旧断言随语义改写。指定矩阵最终无跳过。真实浏览器、真实 IdP、MySQL/Kafka、完整 E2E 非本批范围。
新增决策及理由：认证事实只由受控验证链路产生，签发/SSO 复用按当前策略同一判定（避免代际或签名冒充保证）；只有本次 UV 的 Passkey 可独立满足 MFA，密码+持有因子也可；恢复码只授权重新绑定，确认新因子后从证据中移除；SSO 关闭时交付一次性授权事务而不是长期会话；确认/补充认证重签会话以携带新证据与新代际。
下一批与第一条动作：C3。先读 ADR-0005/0006/0007 与专题 03 §6～§9，从原认证代际贯穿刷新、明确撤销范围（会话/family/Token/账号）、条件轮换与 30 秒结果回取开始；保留 C2 的 amr/auth_time 事实与受限事务规则，不把 Token 签名有效当成认证有效。
~~~


**当前续接点（2026-12-01 10:45 GMT+8）**

~~~text
接手/结束日期：2026-12-01 接续并完成 C3 指定实施与验收；本机 10:08–10:45 GMT+8。
本机分支与提交：implementation/2026-11-30；接手 82a032b，业务/测试 7b4c911，真库用例与契约 ab1ede4；本条续接与证据另行提交。工具与索引未跟踪项原样保留。
远端同步/文件摘要，已构建二进制：31 个代码/测试文件 SHA-256 与 HEAD ab1ede4 逐项一致（同步前与 82a032b 基线一致，无独立改动）；旧源码、二进制与 iam_verify dump 保存在 /opt/iam-dev/backups/C3-20261201/。auth/admin/worker 重建退出码 0，摘要见 C3-20261201/binaries.sha256。
本批问题/用例编号与完成范围：N01/N02/N03/N05/N16、P1-09 / C06～C08、C16～C22、C23～C30。显式 Target（account/session/family/token）取代「UserID 非空即全局」；账号范围先递增 DB credential_version 再写标记；会话/family/单 Token 用长期显式标记，取消秒级 iat 与毫秒 marker 比较；原认证 Methods/AuthTime/family 贯穿 code/refresh/token（新增 fid）；刷新采用准备→条件提交→30 秒同次回取，回取重检当前有效性。服务端契约见 docs/archive/2026-11-30/C3-REVOCATION-REFRESH-CONTRACT.md。
已执行命令、结果及证据目录：本机 make test、make lint、git diff --check 通过；远端真实 PG/Redis 下 TestC3RealDependencies 两次 PASS、C3 单元 7 例 PASS、auth-service 全量 21 包 PASS。正式 auth 二进制 HTTP 200、gRPC health SERVING、限时退出码 124。证据见 docs/archive/2026-11-30/evidence/C3-verification.md，原始日志在 /opt/iam-dev/logs/implementation/C3-20261201/。
迁移在 iam / iam_verify / MySQL 的实际状态：iam、iam_verify、iam_c1_migration 各 18 条 PostgreSQL 迁移，本批未新增 schema；MySQL profile 仍未接线；iam_b3_migration 保留 17 条旧快照。C3 夹具租户/应用剩余 0。
正在运行的进程、故障开关及需恢复事项：auth 由 timeout 正常停止，无 8080/8081/18090 监听；admin/worker 未运行；无故障开关。Redis 中 C3 相关 sso/refresh/revocation/code 测试键清理为 0，仅保留既有 lockout 键。
失败/跳过及原因：真库用例首次因 flow.Exchange 缺客户端认证上下文失败，补齐 WithClientAuthentication 后通过；提交状态机首次因内存提交后端与 onetime 存储分离导致第二次轮换失败，改为同步写回并 Seed 后 C1/C3 回归通过；旧 iat/UserID 语义断言按新规则改写。指定矩阵最终无跳过。真实浏览器、真实 IdP、MySQL/Kafka、多副本进程与完整 E2E 非本批范围。
新增决策及理由：Target 是唯一范围判定，UserID 只用于归属，避免默认退出误伤其他设备；代际递增是全局作废权威，Redis 标记只作加速；30 秒回取是有可用性/重放时效取舍的项目选定值，不等于额外认证保证；并发冲突与确认重放分别处理，不扩大 family 范围。
下一批与第一条动作：C4。先读 ADR-0010 与专题 03 §5，从未验证邮箱/相同邮箱不同 subject 不得合并、JIT 默认关闭、双向确认与受控映射补真实 PG/Redis 回归，再改联邦绑定；沿用已定规则，不把模拟 IdP 当真实提供方验收。
~~~


**当前续接点（2026-12-01 11:30 GMT+8）**

~~~text
接手/结束日期：2026-12-01 接续并完成 C4 指定实施与验收；本机 11:04–11:30 GMT+8。
本机分支与提交：implementation/2026-11-30；接手 3aa882a，业务/测试 2884d2d，真库失败修正 7642de0；本条续接、契约与证据另行提交。工具与索引未跟踪项原样保留，未推送。
远端同步/文件摘要，已构建二进制：同步前 10 个已有文件与 3aa882a 一致、8 个新文件不存在，无远端独立改动；最终 18 个代码/SQL/测试文件 SHA-256 与 7642de0 逐项一致。备份在 /opt/iam-dev/backups/C4-20261201/（两库 dump、MySQL dump、旧二进制、runtime.env 0600）；auth/admin/worker 重建退出码 0，摘要见 C4-20261201/binaries.sha256。
本批问题/用例编号与完成范围：P0-04 / C05 / C47～C49。identities 绑定键改为租户+来源命名空间+稳定 subject+状态；link_by_email 即使为 true 也忽略；JIT 默认关闭、显式开启后同事务建号且不加入组织/授予角色；自助绑定要求近期真实本地认证与外部 IdP 独立认证双向确认，state 用途隔离、绑定不签会话；admin POST /api/v1/identity-mappings 受 RBAC/ABAC 与可信 actor 约束；解绑保留最后一种登录方式。服务端契约见 docs/archive/2026-11-30/C4-FEDERATED-BINDING-CONTRACT.md。
已执行命令、结果及证据目录：本机 go test/vet/diff --check 通过；远端真实 PG/Redis 下 TestC4RealDependencies 两次 PASS、无跳过；auth-service 全量 go test ./... 退出 0；platform federation 与 admin mapping 单测退出 0；跨批真库 C2/C3、C1 联邦 E2E、Gorm/Redis state 回归全部 PASS。正式 auth 二进制 HTTP 200、gRPC health SERVING、限时退出码 124。证据见 docs/archive/2026-11-30/evidence/C4-verification.md，原始日志在 /opt/iam-dev/logs/implementation/C4-20261201/。
迁移在 iam / iam_verify / MySQL 的实际状态：新增 000020_federated_identity_binding（identities 来源命名空间/状态、users 验证时间、新唯一索引）；PG iam/iam_verify/iam_c4_migration 各 19 条；MySQL iam_c4_migration 20 条；两库均完成 up→up→down→up。MySQL iam 业务 profile 仍未接线；PG 原缺 000013 未补造。iam_verify 的 b1_% 夹具剩余 0。
正在运行的进程、故障开关及需恢复事项：四项基础容器 healthy；auth 由 timeout 正常停止，无 8080/8081/18090 监听；admin/worker 未运行；无故障开关。C4 的 iam:federation:* Redis 键为 0；既有 iam:sso:*=22、iam:sso-user:*=10、refresh=11 是先前批次保留数据，不是本批残留。
失败/跳过及原因：首轮真库三项失败——未验证邮箱 JIT 落到 DB 唯一索引（改为任何占用邮箱都先拒绝）、测试覆盖同一模拟 IdP 单次 PKCE 状态（改为直接写登录用途 state）、测试顺序先清密码再解绑（调整顺序并清掉其余绑定）；管理映射测试缺 actor 曾返回 201（handler 显式 403）。原始失败转录见 evidence/C4-initial-failures.txt，最终指定矩阵无跳过。真实 IdP/LDAP/SAML、真实浏览器、MySQL/Kafka、多副本与完整 E2E 非本批范围。
新增决策及理由：命名空间只取配置的稳定 issuer/实体/目录标识，不含密钥或用户属性，来源替换即失配；邮箱（含已验证）永不作为所有权证明；JIT 建号与绑定同事务且不自动授权；自助绑定把本地会话快照与 state/nonce 指纹一起写入绑定元数据，代际变化与过期认证都拒绝；管理预置必须带可信 actor 并由路由授权，默认拒绝。
下一批与第一条动作：D1。先读专题 02 与 ADR-0001/0004，从可信资源解析、仓储数据范围、事务内复核及字段响应矩阵开始；沿用 B1～B3 的成员生命周期、平台身份域与权威版本规则，不把 C4 联邦登录成功当作组织/角色授权。
~~~


**当前续接点（2026-12-01 12:45 GMT+8）**

~~~text
接手/结束日期：2026-12-01 接续并完成 D1 指定实施与验收；本机 12:26–12:45 GMT+8。
本机分支与提交：implementation/2026-11-30；接手 966919e，D1 业务/真库修正 3982147、38b8db2、980f6a5、b8e560f、9ead069、3e144a7、8198cbb、f54e314；本条续接、契约与证据另行提交。工具/索引未跟踪项原样保留，未推送。
远端同步/文件摘要，已构建二进制：同步前 8 个已有文件与 966919e 一致、5 个新文件不存在，无远端独立改动；最终 13 个文件与 f54e314 逐项 SHA-256 一致（checked=13 mismatches=0）。备份在 /opt/iam-dev/backups/D1-20261201/（原源码、三个二进制、iam_verify dump 0600）。auth/admin/worker 重建退出码 0，摘要见 D1-20261201/binaries-final.sha256。
本批问题/用例编号与完成范围：P0-02/P0-03/N13/N14/N15 的本批边界。新增 internal/datascope 从当前有效绑定/角色/权限/组织路径按资源+动作推导权威范围；成员仓储列表/总数/导出同范围，暂停成员可管理、结束成员不可见；显式 MemberView 返回完整范围内联系方式并剔除认证安全字段，角色投影另需角色查询权限；路径目标优先于 X-Org-ID，X-Resource-Owner 降为 request.owner_claim；成员状态在锁内复核组织范围。契约见 docs/archive/2026-11-30/D1-DATA-SCOPE-CONTRACT.md。
已执行命令、结果及证据目录：本机 go test/vet/diff --check 通过；远端 iam-dev shell 下 TestD1RealDependencies 两次 PASS 无跳过、admin 全量、platform membership/db、rbac、C2/C3 跨批回归均退出 0。正式 admin 无 token 401、auth discovery 200，两者 timeout 退出 124；新路由注册可见且无端口残留。证据见 docs/archive/2026-11-30/evidence/D1-verification.md，原始日志在 /opt/iam-dev/logs/implementation/D1-20261201/。
迁移在 iam / iam_verify / MySQL 的实际状态：本批未新增 schema；iam 与 iam_verify 各 19 条 PG 迁移，MySQL 业务 profile 仍未接线/未验证。d1_% 夹具租户/用户清理为 0。
正在运行的进程、故障开关及需恢复事项：四项基础容器 healthy；admin/auth 由 timeout 正常停止，worker 未运行；无故障开关，无需恢复。
失败/跳过及原因：真库首轮依次暴露 casbin 路径匹配、联表 tenant_id 歧义、操作者计入 A 成员、目标缺角色绑定、裸星号不匹配、夹具列长与 Scan 模型绑定问题；均逐项修正并复跑。指定矩阵最终无跳过。真实 token 管理矩阵、真实浏览器、真实 IdP、MySQL/Kafka、多副本与完整 E2E 非本批范围。
新增决策及理由：数据范围由权威绑定与权限按资源+动作推导，空范围不等于全租户；头只作范围选择，路径真实目标优先；resource.* 只由服务端事实填充；成员状态在写事务内再次核对组织范围，避免授权/组织变化与请求竞态。显式 MemberView 避免共享 User 新字段自动扩大响应。
下一批与第一条动作：D2。先读 ADR-0001～0004 与专题 02 的委派/成员分配章节，从目录发布、grant/revoke 编排与建号分配动作开始；沿用 D1 的范围推导、B1 成员生命周期、B2 平台身份域与 B3 权威版本，不用组织管理权限建号或分配范围外成员。
~~~


**当前续接点（2026-12-01 13:20 GMT+8）**

~~~text
接手/结束日期：2026-12-01 接续并完成 D2 指定实施与验收；本机自 12:48 起。
本机分支与提交：implementation/2026-11-30；接手 77ef1a3，业务/测试 389a905、58b7beb、c88f264、1b18c43；本条续接、契约与证据另行提交。工具/索引未跟踪项原样保留，未推送。
远端同步/文件摘要，已构建二进制：同步前 11 个已有文件与 77ef1a3 一致、2 个新文件不存在，无独立改动；最终 126 个相关源码文件 SHA-256 逐项一致（checked=126 mismatches=0）。备份在 /opt/iam-dev/backups/D2-20261201/（原源码、三个二进制、PG iam_verify 与 MySQL iam_c4_migration dump，0600）。auth/admin/worker 重建退出码 0，摘要见 D2-20261201/binaries-final.sha256。
本批问题/用例编号与完成范围：专题 02 / ADR-0001～0004 的 D2 指定边界。新增 /api/v1/role-delegations 发布/列表/撤回，按 D1 权威范围与 B2 成对目录约束；grant/revoke 统一核对动作范围、成员生命周期、角色作用域与完整继承范围，给本人同校验；角色定义/继承/权限集合保持租户侧上限；建号与租户级分配分开，新增 POST /api/v1/users/:id/memberships 幂等且不恢复暂停成员。契约见 docs/archive/2026-11-30/D2-DELEGATION-PROVISIONING-CONTRACT.md。
已执行命令、结果及证据目录：本机 go test/vet 受影响包与 git diff --check 通过。远端 iam-d2-verify.sh 中 PostgreSQL iam_verify 与 MySQL iam_c4_migration 各两次 TestD2RealDependencies PASS 无跳过，admin 全量+membership 全量 PASS（D2_VERIFY_FAIL=0）；iam-d2-smoke.sh 正式二进制新路由无 token 401、auth discovery 200、admin/auth timeout 退出 124。证据见 docs/archive/2026-11-30/evidence/D2-verification.md，原始日志在 /opt/iam-dev/logs/implementation/D2-20261201/。
迁移在 iam / iam_verify / MySQL 的实际状态：本批未新增 schema；PG iam_verify 19 条、MySQL iam_c4_migration 20 条；MySQL 业务 profile 仍未接线，PG 原缺 000013 未补造。两库 b1_% 夹具租户清理为 0。
正在运行的进程、故障开关及需恢复事项：四项基础容器 healthy；admin/auth 由 timeout 正常停止，worker 未运行；8080/8081/18090 无监听，无故障开关。
失败/跳过及原因：首轮误用仅到 000016 的 iam_b1_migration 库，改用 iam_verify/iam_c4_migration；建号夹具空邮箱唯一性冲突改为显式唯一邮箱；HR 夹具被租户角色授予污染，改授独立目标并单独授予角色维护权限。指定矩阵最终无跳过。真实 token 管理矩阵、真实浏览器、真实 IdP、MySQL/Kafka、多副本、组织内职务修改与完整 E2E 非本批范围。
新增决策及理由：目录条目仍是角色/完整范围成对事实；租户根因具备发布权限不再要求第二份目录副本，其他操作者逐对命中目录；租户角色与平台能力不能由组织来源产生；角色权限授予上限为操作者自身持有该权限；建号与成员分配分别授权，新增关系在事务内重查并保留其他组织/授权。
下一批与第一条动作：E1。先读专题 04 的 P1-04/P1-05/P1-10/P2-01，从真实客户端 CRUD/激活、用户事务与状态映射、前端/SDK 契约一致开始；沿用 D2 的目录/范围与 C1～C4 的协议/认证规则，不把 D2 真库矩阵当作正式 HTTP token 管理矩阵。
~~~


**当前续接点（2026-12-01 13:45 GMT+8）**

~~~text
接手/结束日期：2026-12-01 接续并完成 E1 指定实施与验收；本机自 13:11 起。
本机分支与提交，未提交修改：implementation/2026-11-30；接手 7e3ceda，业务/测试/真库修正 7e5b115、33c5c78、3e256b2、a7d008f、d892b78、a7983b5；本条续接、契约与证据另行提交。工具/索引未跟踪项原样保留，未推送。
远端同步/文件摘要，已构建二进制：同步前 28 个已有文件与 7e3ceda 一致、10 个新文件不存在，无独立改动；最终 38 文件 SHA-256 全部一致。备份 /opt/iam-dev/backups/E1-20261201/（原源码、旧二进制、配置）。iam-dev build 退出码 0；最终摘要见 /opt/iam-dev/logs/implementation/E1-20261201/binaries-final.sha256。
本批问题/用例编号与完成范围：P1-04/P1-05/P1-10/P2-01；C2/C3/C4 前端与 SDK 待接入项。新增 /api/v1/apps CRUD/secret 轮换与 /api/v1/users/:id/logout-all；建号与初始组织关系单事务、操作收据先于唯一性预检查、返回实体带权威 version；UI disabled↔后端 suspended 映射；sdk-js/sdk-react/pages-web 消费 authorization_url、三种 MFA 挑战码、request_id 与受限绑定/确认；console 接入应用 CRUD 与受控身份预置。契约见 docs/archive/2026-11-30/E1-ADMIN-CLIENT-CONTRACT.md。
已执行命令、结果及证据目录：本机 make test/make lint/git diff --check 通过；远端 PG iam_verify 与 MySQL iam_c4_migration 各两次 TestE1RealDependencies PASS，admin 全量+membership+uow PASS，pnpm typecheck 与四个前端包测试 PASS；正式 auth/admin 二进制上 TestE1ProductionClientLogin 两次 PASS（public/confidential 注册→PKCE→code→userinfo，停用后再次登录拒绝，auth Discovery 200，管理路由无 token 401），C1 正式 RP 回归 PASS 无跳过。见 docs/archive/2026-11-30/evidence/E1-verification.md，原始日志 /opt/iam-dev/logs/implementation/E1-20261201/。
迁移在 iam / iam_verify / MySQL 的实际状态：本批未新增 schema；iam 与 iam_verify 各 19 条 PG 迁移，MySQL iam_c4_migration 20 条；PG 原缺 000013 未补造，MySQL 业务 profile 仍未接线。
正在运行的进程、故障开关及需恢复事项：四项基础容器 healthy；正式 auth/admin TERM 退出码 0，8080/8081/18090 已释放，无 worker；无故障开关。E1 失败运行遗留 b1_* 夹具与 Redis 会话已清理，两库 b1 租户/apps 为 0。
失败/跳过及原因：真库首轮重放被唯一性预检查误判、冲突哨兵丢失、UoW 收据用 domain.User JSON 丢 version 导致 SCIM ETag 为空、正式进程夹具 DSN 不匹配、生产用例缺 gRPC 撤销器、C1 回归缺环境变量 SKIP、脚本日志文件名非法；均逐项修正并保留原始失败目录，最终指定矩阵无跳过。真实浏览器、自助联邦绑定 UI、真实 IdP、Kafka/MySQL 业务 profile、多副本完整矩阵、Back-Channel 与部署非本批范围。
新增决策及理由：Idempotency-Key 存在时先由 UoW 收据判定，避免把同次已提交结果判成重复；收据只存 ID 并重读完整实体，version/credential_version 等 json:"-" 事实不能被序列化丢失；应用登记集中校验并与 C1 执行规则一致，管理 audience 一律拒绝；secret 只在创建/轮换返回一次；前端状态词汇只在 adapter 映射，领域保持 active/suspended。
下一批与第一条动作：E2。先读专题 04 §9.3 与 ADR-0006，从精确独立登出回调/client_hint/state 回传、Back-Channel 登记与签名/重试、实际 RP 会话关闭开始；沿用 C3 的 session/token 范围与 E1 的正式进程验证路径，不把 E1 新客户端登录当作登出闭环。
~~~


**当前续接点（2026-12-01 14:25 GMT+8）**

~~~text
接手/结束日期：2026-12-01 接续并完成 E2 指定实施与验收；本机自 13:49 起。
本机分支与提交：implementation/2026-11-30；接手 8adf73c，业务/测试 c3e0fe3、e614d2b、0c3d323；本条续接、契约与证据另行提交。工具/索引未跟踪项原样保留，未推送。
远端同步/文件摘要，已构建二进制：同步前 9 个已有文件与 8adf73c 一致、12 个新文件不存在，无远端独立改动；最终 21 个代码/SQL/测试文件 SHA-256 与 0c3d323 逐项一致（source-check.log）。备份 /opt/iam-dev/backups/E2-20261201/（原源码）。iam-dev build 退出码 0，最终摘要见 E2-20261201/binaries-final.sha256。
本批问题/用例编号与完成范围：N20 / O10/O11 的指定边界。end_session 验签 id_token_hint 并绑定 client_id/client_hint，post_logout_redirect_uri 与客户登记集合逐字匹配并回传特殊字符 state；无 hint 时用当前 SSO Cookie 会话和 client_id。撤销目标仅为来源 sid 或 jti，不清除其他会话 Cookie。管理端新增 back_channel_logout_uri 与 back_channel_logout_session_required 持久化；本地撤销后只通知本次会话实际使用过的登记 RP，RS256 签名 logout token 含 events/sid/jti 且无 nonce，Redis 持久化队列支持原子领取、指数退避重试与稳定 jti 去重。契约见 docs/archive/2026-11-30/E2-LOGOUT-BACKCHANNEL-CONTRACT.md。
已执行命令、结果及证据目录：本机 make test、make lint、git diff --check 通过；远端 /tmp/e2-verify.sh 中 PG iam_verify 与 MySQL iam_c4_migration 登记用例各两次 PASS，真实 Redis 投递/重试/去重各两次 PASS，auth/admin 全量与 pnpm typecheck 通过（E2_VERIFY_FAIL=0）；/tmp/e2-prod.sh 在正式 auth/admin 二进制上 TestE2ProductionLogout 两次 PASS 无 SKIP，C1/E1 回归 PASS，两进程 TERM 退出码 0，端口释放。证据见 docs/archive/2026-11-30/evidence/E2-verification.md，原始日志在 /opt/iam-dev/logs/implementation/E2-20261201/。
迁移在 iam / iam_verify / MySQL 的实际状态：新增 000021_backchannel_logout；PG iam 与 iam_verify 各 20 条，MySQL iam_c4_migration 21 条，列已核对。PG 原缺 000013 未补造；MySQL 业务 profile 仍未接线。
正在运行的进程、故障开关及需恢复事项：四项基础容器 healthy；正式 auth/admin 已 TERM 退出，8080/8081/18090 无监听；worker 未运行；无故障开关。E2 夹具与 iam:bc:* Redis 键已清理。
失败/跳过及原因：首轮 finishScript 未把 retrying 作业重新入队；测试 cleanup 在 Redis 连接关闭后失效留下旧状态键；生产用例曾把「重试复用同一 jti」断言成唯一；均逐项修正并保留失败日志，最终指定矩阵无跳过。真实浏览器、真实外部 IdP、Kafka/审计链、MySQL 业务 profile、多副本完整矩阵与最终部署不属本批。
新增决策及理由：精确回调而不是同源匹配，避免开放重定向；client_hint 只是验证入口提示，不能绕过 ID Token 验签；撤销目标只来自可信 sid/jti，缺少目标不退化全局；稳定 jti 让 RP 幂等处理至少一次投递，Redis 队列只承载通知，不改变 IAM 权威撤销。
下一批与第一条动作：F1。先读专题 05 与 ADR-0011，从生产审计接线、outbox relay confirms、工作/提示队列及退避/DLQ 开始；沿用 E2 的通知边界，不把 Back-Channel 投递当作审计或 MQ 可靠投递已验收。
~~~


**当前续接点（2026-12-01 15:05 GMT+8）**

~~~text
接手/结束日期：2026-12-01 接续并完成 F1 指定实施与验收；本机自 14:27 起。
本机分支与提交，未提交修改：implementation/2026-11-30；接手 a45daca，本批提交 2178db2、2acfd2f、b1a7a16、c4768e3、df3ee2a、0b8cf62、0e5f7a7、1a13e50、503db16；本条续接、契约与证据另行提交。工具/索引未跟踪项原样保留，未推送。
远端同步/文件摘要，已构建二进制：最终 25 个源码/迁移/测试文件 SHA-256 与 503db16 逐项一致（checked 25 mismatches 0）；同步前 22 个已有文件与 a45daca 基线一致、3 个新文件不存在，无远端独立改动。备份 /opt/iam-dev/backups/F1-20261201/（原源码、三旧二进制、PG iam/iam_verify 与 MySQL iam_c4_migration dump，0600）。iam-dev build 退出码 0，摘要见 /opt/iam-dev/logs/implementation/F1-20261201/binaries-final.sha256。
本批问题/用例编号与完成范围：ADR-0011；专题 05 / P2-01、N06/N07 的 F1 边界。新增 outbox.Writer/Relay：租约抢占、publisher confirm/mandatory、有界退避与死信；登录成功/失败先写持久审计事实再交付凭据；UoW domain.changed 投影为审计行并保留 outcome；RabbitMQ 工作/重试/提示/DLQ 拓扑与 Kafka partition 失败不越 offset。契约见 docs/archive/2026-11-30/F1-EVENT-DELIVERY-CONTRACT.md。
已执行命令、结果及证据目录：本机 make test、make lint、git diff --check 均退出 0；远端 /tmp/f1-verify.sh 最终 F1_VERIFY_FAIL=0、go_full_exit=0，PG iam_verify 与 MySQL iam_c4_migration 的 outbox 用例、MQ 适配器、审计/登录接线各两次 PASS 无 SKIP，真 RabbitMQ 投递 PASS；/tmp/f1-prod.sh 最终 F1_PROD_FAIL=0，正式 auth+worker 上真实登录→审计 PASS、两个 auth 各收到 policy hint、提示队列与 DLQ 可见且退出后端口释放；/tmp/f1-outage.sh 最终 F1_OUTAGE_FAIL=0，broker 停机期间事件保持 pending，重启后 published/delivered 均为 1。证据见 docs/archive/2026-11-30/evidence/F1-verification.md，原始日志在 /opt/iam-dev/logs/implementation/F1-20261201/。
迁移在 iam / iam_verify / MySQL 的实际状态：新增 000022_reliable_event_delivery；PG iam、iam_verify 各 21 条，MySQL iam_c4_migration 22 条，down→up 后表存在；PG 原缺 000013 未补造，MySQL 业务 profile 仍未接线。f1/b1 夹具、死信与瞬时测试队列已清理。
正在运行的进程、故障开关及需恢复事项：四项基础容器 healthy；正式 auth/worker 均由脚本 TERM 退出，8080/8082/18090/18091 无监听；admin 未运行；无故障开关。RabbitMQ 已恢复运行。
失败/跳过及原因：早期出现 relay 全局统计/跨租户抢占干扰、旧队列参数冲突、重试 TTL 变更冲突、缺 B1_REDIS_ADDR 导致旧真库用例失败、审计夹具未清理；均逐项修正/清理并复跑，最终指定矩阵无跳过。Kafka 无真实 broker，仅注入 writer/reader 适配器级验证；真实浏览器/IdP/MySQL 业务 profile/多副本完整权限矩阵与最终部署非本批范围。
新增决策及理由：生产审计事实先持久再交付凭据，写入失败返回 503，不把未落事实的成功返回调用方；relay 租约与稳定事件 ID 支持多 worker 与重复投递，确认后才标记发布；重试队列名纳入 TTL 以兼容配置变化；每实例 exclusive 提示队列不复用工作竞争语义，丢失提示由权威版本恢复。
下一批与第一条动作：F2。先读专题 05 §6/§8.3 与 ADR-0011，从消费收据同事务、审计链头/序号并发线性、通知/Webhook 独立投递记录与可信检查点开始；沿用 F1 的 outbox/relay 与确认边界，不把审计哈希当作防数据库重写，不把 Back-Channel 重试当作 Webhook 独立投递已验收。
~~~


**当前续接点（2026-12-01 15:36 GMT+8）**

~~~text
接手/结束日期：2026-12-01 接续并完成 F2 指定实施与验收；本机自 15:07 起。
本机分支与提交，未提交修改：implementation/2026-11-30；接手 572a8d5，业务/测试提交 9d94cdc、d35b705、dca3b20、837f193、3889a3a、0ac2e92、8a2e538；本条续接、契约与证据另行提交。未跟踪工具项原样保留；另有非 F2 的 .gitignore graft/ 忽略规则未提交，未纳入本批，未推送。
远端同步/文件摘要，已构建二进制：最终 18 个变更文件先按 572a8d5 核对远端无独立改动，后逐项 SHA-256 一致；后续修正文件分别按 18/3/4/3/2 文件同步核对，mismatches 均为 0。备份 /opt/iam-dev/backups/F2-20261201/（原源码、三旧二进制、PG iam/iam_verify 与 MySQL iam_c4_migration dump、0600 配置）。iam-dev build 退出码 0；最终摘要见 /opt/iam-dev/logs/implementation/F2-20261201/binaries-final.sha256。
本批问题/用例编号与完成范围：ADR-0011；专题 05 / N08 的 F2 边界。consumer_receipts 与审计行/链头同事务，冲突 ID 隔离且不再触发外部副作用；audit_chain_heads 按租户锁定并分配单调序号，AuditChain.Verify 可线性重验，HMAC 签名检查点可导出；delivery_records 用 event_id+kind+target_key 独立记录通知/Webhook，成功目标不因其他目标失败重发，未到期重投保持 MQ 未确认，SMTP/短信超时为 unknown。契约见 docs/archive/2026-11-30/F2-DELIVERY-RECEIPT-CONTRACT.md。
已执行命令、结果及证据目录：本机 make test、make lint、git diff --check 通过；远端 /tmp/f2-verify.sh 最终 F2_VERIFY_FAIL=0、go_full_exit=0，PG iam_verify 与 MySQL iam_c4_migration 各两次通过三组 F2 用例、worker/F1 回归与 MQ 适配器，pg_f2_residual=0；/tmp/f2-prod.sh 最终 F2_PROD_FAIL=0，正式 auth+worker 上 F1 登录审计回归 PASS，F2 正式进程用例两次 PASS（ok_hits=1、fail_hits=2、chain_sequence=1），签名检查点文件 2551 字节，端口释放。证据见 docs/archive/2026-11-30/evidence/F2-verification.md，原始日志在 /opt/iam-dev/logs/implementation/F2-20261201/。
迁移在 iam / iam_verify / MySQL 的实际状态：新增 000023_f2_delivery_receipts；PG iam、iam_verify 各 22 条，MySQL iam_c4_migration 23 条；PG down→up 通过，MySQL 首次失败日志保留后修复条件 DDL 并 down→up 通过。PG 原缺 000013 未补造，MySQL 业务 profile 仍未接线。F2 夹具与 Redis/RabbitMQ 测试状态已清理。
正在运行的进程、故障开关及需恢复事项：四项基础容器 healthy；正式 auth/worker 由脚本 TERM 退出，8080/18090 已释放，admin 未运行；无故障开关。检查点密钥保留在 /opt/iam-dev/config/f2-checkpoint-key（0600），未上传、未打印。
失败/跳过及原因：三轮真库/生产失败依次暴露冲突收据计数、Webhook 状态未随错误变化、nil 详情重算、未到期投递被提前 ACK、检查点时间戳精度、测试预期错误、MySQL 非幂等 down/歧义列、迟到删除租户与重复检查点导出；均保留原始日志并修正复跑，指定矩阵最终无跳过。完整套件两次单独失败于既有 TestE2BackchannelRealRedis 的 active=1 时序断言，三次隔离重跑及完整套件复跑通过；验证脚本仅在其为唯一失败时保留首轮日志并重试一次。真实 SMTP/第三方接收端、Kafka broker、真实浏览器/IdP、MySQL 业务 profile 与最终部署非本批范围。
新增决策及理由：同一 event_id 同内容确认、不同内容隔离 conflict，不以唯一约束冲突作为无限重试；每租户链头作为审计序列唯一互斥点，链头/日志/收据同事务，兼容旧行两种详情序列化；外部目标按独立收据重试，成功目标不重发，未到期重投不 ACK；签名检查点用数据库外密钥，哈希链只证明给定链头下的一致性，不冒充防数据库重写。
下一批与第一条动作：G。先读专题 06，从完整外部 profile、TLS/CORS/Cookie、真实浏览器与独立进程的最终能力矩阵开始；沿用 F1 的 outbox/confirm 与 F2 的收据/链/投递边界，不把 F2 的本地 HTTP Webhook 与模拟检查点当作真实第三方或外部归档验收。
~~~


**当前续接点（2026-12-01 16:15 GMT+8）**

~~~text
接手/结束日期：2026-12-01 接续并完成 G 指定外部 profile 验收；本机自 15:41 起。
本机分支与提交：implementation/2026-11-30；接手 c4236db，业务/测试提交 d1fbe6e、42e3f19；本条续接、G 契约与证据另行提交。既有 .codegraph/.ignore/.workbuddy-ai/graft 未跟踪项与 .gitignore 的 graft/ 忽略改动原样保留；未推送。
远端同步/文件摘要，已构建二进制：41 个变更文件同步前与 c4236db 基线一致（mismatches=0），同步后与 d1fbe6e 逐项 SHA-256 一致（checked=41 mismatches=0）；F2 用例修正文件单独核对一致。备份 /opt/iam-dev/backups/G-20261201/（原 repo、三个旧二进制、PG iam/iam_verify 与 MySQL iam_c4_migration dump，0600）。iam-dev build 与 pages/console pnpm build 退出 0；最终摘要见 /opt/iam-dev/logs/implementation/G-20261201-binaries.sha256。
本批问题/用例编号与完成范围：专题 06 / G。外部 HTTPS profile（自签 localhost 8443/8444）、正式 auth/admin/worker 与 pages/console 静态产物、COOKIE_SECURE/TRUSTED_PROXIES 受控代理判定、host-only Secure Cookie、CORS/WebAuthn/PAGES/Redis URL/Kafka TLS+SASL/迁移目录与 Chart+console 发布接线。经 HTTPS 代理复跑 C1/E1/E2/F1/F2 正式矩阵两次均无 SKIP；真实浏览器完成登录、Secure Cookie、SSO 授权码+token 兑换、console 运行配置与未授权 401。契约见 docs/archive/2026-11-30/G-DEPLOYMENT-CONTRACT.md。
已执行命令、结果及证据目录：本机 make test/make lint/git diff --check、pnpm -r typecheck/test、helm lint（默认/private/saas）与 helm template 断言通过；远端 /tmp/g-verify.sh 两次 G_VERIFY_FAIL=0。证据见 docs/archive/2026-11-30/evidence/G-verification.md，原始日志在 /opt/iam-dev/g-profile/logs/（verify-accepted-1/2.log、browser-results.txt、auth/admin/worker 日志、exits.log）。
迁移在 iam / iam_verify / MySQL 的实际状态：本批未新增 schema；PG iam/iam_verify 各 22 条，MySQL iam_c4_migration 保持验证库，业务 profile 仍未接线。
正在运行的进程、故障开关及需恢复事项：验收进程已 TERM 停止，iam-g-proxy 容器已移除，8080/8081/18090/8443/8444 无监听；四个基础容器 healthy，无故障开关。浏览器临时 RP g-browser-rp 已删除（剩余 0），本轮 SSO 会话键已清，iam:sso:* 剩余 91 个为先前批次数据。
失败/跳过及原因：夹具 DSN 误指 iam_verify、连续矩阵共享登录桶触发 429、IP issuer 被 WebAuthn 拒绝、F2 delivery 状态竞态与 worker 立即重试、nginx 挂载权限 403；均保留失败日志并修正/复跑，最终指定矩阵无跳过。公网域名/CA、K8s 集群、gRPC mTLS、Kafka broker、MySQL 业务 profile、真实 IdP/邮件/短信、多副本 HA 不在本批范围。
新增决策及理由：Cookie Secure 只由部署级 HTTPS 策略给出，受控代理以直接对端为准；样例与 Chart 的配置名必须对应真实读取点；静态前端通过同源 /config.json 取得外部域名，不把构建产物与域名绑定；Kafka/Redis 的 TLS/凭据必须真正传入连接构造器。没有以 A～F 通过推断完整 IAM 已在所有部署形态 work。
下一批与第一条动作：无待执行指定批次；G 的指定边界已验收。后续若扩展真实公网/K8s/Kafka/MySQL/mTLS/真实外部提供方，应新建独立验收记录，先固定受维护镜像摘要与证书/密钥流程，再按 06 §5～§6 重新跑主链路与故障矩阵。
~~~

## 9. 常驻容器测试环境（2026-12-02 新增）

用户决定把 `47.114.47.216` 作为常驻测试环境，后续改动都要同步到服务器，且服务用 Docker 容器、在 ECS 上构建。A1～G 的指定验收结论不变；本节只描述测试环境的使用方式，不把临时验收升级为正式公网/备案验收。

| 用途 | 地址 |
|---|---|
| 登录页 / pages | https://iam.47.114.47.216.sslip.io/ |
| 管理控制台 | https://console.47.114.47.216.sslip.io/ |
| OIDC Discovery | https://iam.47.114.47.216.sslip.io/.well-known/openid-configuration |

`sslip.io` 免费公共 DNS 把域名中内嵌的 IP 解析回该 IP，因此无需自有 DNS；证书是 ECS 上生成的自签证书，浏览器须忽略告警。该地址只用于测试，不等同于公网域名/CA 或 ICP 备案验收。用户已放行 ECS 安全组 TCP 443；公网 healthz、pages/console、config.json、Discovery 与未登录 401 均验证通过。

从本机部署最新代码：

~~~sh
deploy/ecs/deploy.sh
~~~

脚本同步源码、在 ECS 构建镜像、生成 0600 运行配置和自签证书、幂等登记 OAuth 回调、执行迁移并重启 Compose 栈。只需发布单个服务时可用 `deploy/ecs/deploy.sh --services pages-web`（部分发布会跳过配置重写、OAuth 登记、迁移和全量 up，只构建并重启目标容器）。换服务器时复制 `deploy/ecs/test-env.env.example` 为 `deploy/ecs/test-env.env`，按新目标修改 SSH、域名、端口、远端目录和基础设施容器名；该本地配置不提交 Git。细节见 [远端开发环境](../../REMOTE-DEV-ENV.md) 的 2026-12-02 常驻容器测试环境一节。

测试环境登录用户名为 `admin`，租户为 `t-bootstrap`。密码不在文档中保存；从本机按需读取：

~~~sh
ssh -F /Users/C5406922/.ssh/iam_ecs_dev.conf iam-dev-ecs \
  'cat /opt/iam-dev/config/bootstrap-admin-password'
~~~

不要把密码写入文档、Git 或日志。
