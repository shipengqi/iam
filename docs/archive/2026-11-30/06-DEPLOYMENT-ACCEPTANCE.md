# 06：部署接线、能力状态与最终验收

范围：P1-11、P2-01 尚未落地的产品入口，以及跨报告的验收条件。ECS 基础环境及部分原有构建/集成测试已完成，原始 auth 启动失败已复现；完整部署和业务行为仍待 V。实际状态见 [远端环境记录](../../REMOTE-DEV-ENV.md)。

## 1. 运行配置应作为模块 interface 管理

同一个名字在多个进程中有不同语义、样例变量代码不读、前端配置只在构建期生效等问题，会让库内正确的实现无法通过真实入口使用。配置不是独立于实现的文档工作。

证据：configs/*.env.example；packages/go/platform/mq/open.go:16；deploy/helm/iam/templates/configmap.yaml；auth/admin main；apps/pages-web/src/App.tsx:70；deploy/docker/nginx-pages.conf。

| 当前断点 | 影响 | 建议 |
|---|---|---|
| AUTH_GRPC_ADDR 同时作为 auth 监听地址和 admin 拨号目标 | Chart 将 :18090 注入两个独立 Pod，admin 无法找到 auth | A2 已拆成 AUTH_GRPC_LISTEN_ADDR / AUTH_GRPC_TARGET，开发配置移除旧变量；Chart target 使用 auth Service DNS（[证据](evidence/A2-verification-6f0defd.md)） |
| 样例配置 MQ_URL，实际读取 RABBITMQ_URL | 修改样例不改变实际目标，可能仍拨 localhost | 配置名与代码消费一一核对 |
| pages 静态 Nginx 不代理 /api，UI 默认同源读配置 | 页面加载后无法读取真实认证配置 | 明确代理或受控的前端运行配置 |
| Chart 缺完整 CORS、pages 地址、console 发布配置 | 域名拆分后登录/回调/数据加载失败 | 给出一个真正闭环的部署 profile |
| migrate.sh 使用 /migrations 绝对路径 | 原生机器从仓库执行会找不到迁移 | 使用受控目录参数/迁移工具，区分容器与原生入口 |
| Redis 构造器只传 Addr，Kafka 默认构造器缺目标认证配置 | 不能直接接入所有有密码/TLS/SASL 的远端服务 | 核对实际连接契约，按需补适配，不能仅配置一个地址 |

Cookie Secure 还需要真实部署核实：当前调用方依据 req.TLS 判断；TLS 在反向代理终止时，应用请求可能是 HTTP。需要受控代理信任和外部传输策略，验证实际 Cookie 属性。COOKIE_DOMAIN 的样例声明也要核对实现，不能以样例注释为行为证据。

## 2. 功能状态需要按真实入口表达

| 能力 | 当前审查结论 | 关闭缺口所需证据 |
|---|---|---|
| 默认密码 + SSO + console | 历史临时诊断版本正向成功，原始启动仍有断点 | 正式源码、实际部署完整成功 |
| 标准 OIDC / Go SDK | 协议响应不兼容 | 独立标准 RP 通过 |
| 组织授权/数据范围 | 用户已确认所需范围，当前查询未实现 | 02 的正反向访问矩阵 |
| MFA / Passkey / 联邦 | 有实现，因子模型和认证保证有断点 | 03 的跨入口/恢复矩阵 |
| 用户管理 | 创建、停用及事务存在错误 | 04 的 UI→存储→再次认证验证 |
| 应用运行时管理 | 表及读取存在，管理入口未完整闭环 | 注册新应用后真正登录 |
| 审计/活动列表/Webhook | 消费实现存在，生产接线和展示未闭环 | 实际业务事件产出并可靠消费 |
| 品牌发布、部分策略页、会话管理/强制下线 | 局部能力或 localOnly，需逐动作核对 | 持久化、执行生效、刷新可见 |
| RP-Initiated / Back-Channel Logout | 前者已有不完整接口，后者尚缺实现 | 前者协议/范围修复及登记 RP 本地会话真实失效；未实现部分不算完成 |

功能延期可以讨论，但需要在入口、文档和验收范围中明确；不应把演示按钮的本地成功计作产品已实现。

## 3. 对另一台机器的最小验证前置条件

环境信息包括 Go/Node/pnpm 版本、数据库类型、可访问 Redis、所选 broker、认证/TLS 方式、应用监听/外部域名。并非所有阶段都要同时使用所有 broker：先选一个生产驱动完成完整链路，再按承诺范围验另一个驱动。

准备独立验证数据库、Redis namespace/实例、RabbitMQ vhost 或 Kafka topic/group。使用已有服务，避免混入其他业务的数据。记录源码提交和配置，确保各进程来自同一提交。

迁移必须与当前源码匹配。当前 PostgreSQL 有 14 个 up 迁移，MySQL 有 15 个；000013 是 MySQL 的独立补强，PostgreSQL 没有对应单独文件，不应仅因编号不连续而补造迁移。检查实际数据库已执行哪些，而不是按历史脚本“只需 000001～000009”的注释判断。原生验证不要直接调用依赖容器 /migrations 的脚本。

验证用例应自建夹具。现有测试有固定 t_test、t_rbac、u_rbac、org_root、viewer 等依赖：没有夹具时部分会 fail，部分会 skip。不能仅设置 TEST_PG_DSN 就认为真实链路覆盖齐全。两个被跳过的策略测试实际都依赖 t_rbac 夹具。

建议每个用例使用独立数据并自行清理；seed 只负责引导身份和固定 RP。初次将共享夹具问题理清后，才能让“第二次运行也通过”成为可信门禁。

## 4. 已有验证入口的正确用途

| 入口 | 当前用途/限制 |
|---|---|
| make test / make lint / make build | 工作区编译、静态与现有测试；默认包含跳过 |
| 远端 iam-dev verify | 各项退出码写入 build-status.txt；脚本本身可能始终返回 0，须逐项核对日志/skip，不加载 runtime.env |
| TEST_PG_DSN、TEST_DB_DRIVER | 部分仓储真库测试；历史命名在 MySQL 下仍为 TEST_PG_DSN |
| TEST_REDIS_ADDR | 部分 Redis 测试 |
| E2E_DB_DSN、E2E_REDIS_ADDR / make test-e2e | WebAuthn、联邦、SCIM 专项；部分代码固定 PostgreSQL，不能直接换 MySQL DSN |
| RABBITMQ_URL / KAFKA_BROKERS | broker 专项；连通测试不等于消费重试/多副本验证 |
| pages-web test:e2e | 当前 mock 后端的浏览器 UI 测试，不能代替真实登录 |

需要补独立进程的真实 HTTP/RPC/浏览器验证。PG、MySQL、RabbitMQ、Kafka 各自报告结果，不能用一个实现的成功推导另一个也成功。不要把当前仍有 broker/固定夹具 skip 的命令记为全覆盖通过。

## 5. 已选定的部署与验证默认方案

### 5.1 当前机器与首个完整 profile

首个验证 profile 使用 ECS 的 PostgreSQL、Redis、RabbitMQ 和原生工具链；基础端口保持回环监听，浏览器通过 SSH 隧道访问，独立进程运行 auth/admin/worker/pages/console。当前持续运行的仅三个基础服务，auth 原始版本仍在种子预热退出；不能把环境准备或模块 E2E 通过写成完整登录通过。

PostgreSQL 为第一验收数据库；MySQL 支持保留并单独验证 15 份基线迁移及新增迁移。RabbitMQ 为第一交付驱动；Kafka 的 offset/故障路径仍需独立修复与验证。未安装或未跑的实现明确保留未验证状态，不能靠更换默认驱动关闭其问题。

RabbitMQ 当前镜像实际为 3.9.11，后续固定受维护版本和摘要，经兼容性检查后作为正式基线；不再用 floating tag 推断版本。单 ECS 验证提交/交付逻辑，不能证明多节点数据库/broker 高可用。

### 5.2 生产连接、发行者与 Cookie

配置分开监听与拨号：选定 AUTH_GRPC_LISTEN_ADDR 和 AUTH_GRPC_TARGET 两种语义，Chart 分别传内部监听地址与 auth Service DNS。Redis 使用受控 URL/明确用户名密码、TLS 参数，broker 参数与代码真实读取字段一致；配置缺失不在正式 profile 默默退化为内存/no-op。

每个身份域使用固定 issuer 和受控外部 URL，前端、Discovery、回调、RPID/Origin 和反向代理配置一致。SSO Cookie 默认仅认证 host 使用，Secure、HttpOnly、SameSite=Lax，按身份域区分；生产采用 __Host- 前缀时满足无 Domain、Path=/ 等约束，不共享 Cookie 给产品子域。SSO 通过授权重定向复用，各 RP 持有自己的本地会话。

生产 Cookie Secure 根据明确外部 HTTPS 策略设置，不仅依赖 req.TLS；只有受控代理可以提供转发协议/真实客户端地址，显式配置代理信任及 CORS allowlist。HTTP 开发例外限定 localhost/SSH profile，不能沿用为生产默认。

服务间 RPC 采用认证的 TLS/mTLS 与调用者/方法权限，写型凭据或身份 RPC 只允许受控服务；仅配置 TLS 不能允许任意客户端声明租户、主体及资源事实。外部身份源及 Webhook 地址使用受控目的地策略，内部地址例外由平台部署配置，不能依靠客户端提供 URL 取得内部服务访问权。

### 5.3 完成与发布界限

缺关键存储、密钥或可信域配置时不就绪；能启动不等于能鉴权，readiness 检查包含当前装配，liveness 不因 broker 短暂不可用而无控制重启。broker 故障时已持久 outbox 可以积压，权威授权仍需主库/会话状态成立。

正式演示/验收必须使用实际后端，mock/localOnly 演示明确标识。迁移先在验证库演练，源码、生成的 proto、工具链、配置及数据库版本保持一致；敏感配置和备份不进入仓库/报告。真实短信、邮件、SAML/LDAP/CAS 等连接用实际或明确模拟的来源分别标注，模拟不算真实供应商验收。

新模型上线前无代际/认证保证的旧 Token 和会话需重新认证，不根据现有用户标记补填。迁移数据和引导平台身份使用受控来源；环境变更及新的验证结果记入独立记录，不能改写历史证据为本轮通过。

## 6. 跨专题最终验收顺序

1. **01**：正式二进制有种子可启动，正常/冷加载/重载工作，租户生命周期拒绝，故障返回可区分。
2. **02**：A/B 数据范围、字段和组织关系操作、平台角色委派全部符合已选规则。
3. **03**：非 SSO、MFA 首登和因子选择、撤销代际、授权码、refresh、长期 SSO 故障矩阵通过。
4. **04**：独立 RP 与实际管理 UI 完成协议/用户/应用操作，事务与状态持久化正确。
5. **05**：真实业务事件、多副本失效、故障重试、并发审计、重启恢复通过。
6. **06**：使用实际外部域名、代理、独立进程/部署入口重跑上述主链路。

每批提交应保留可验证结果后再继续。涉及跨专题的基础模型变更，例如 credential_version、平台角色来源、数据范围，不应靠相互矛盾的局部补丁同时推进。

## 7. 结果记录模板

~~~text
问题/用例编号：
源码提交：
数据库/broker/客户端版本：
应用监听、外部域名与必要配置：
夹具与主体权限：
操作步骤：
期待结果：
实际结果：
日志/HTTP/RPC/DB 证据：
并发/重启/第二次运行结果：
跳过项与原因：
规则来源：用户确认 / 授权默认选择
状态：已确定 / 待实现 / 待验证 / 已验证
~~~

最终“work”的结论需要正常使用、拒绝越权、变更生效、失败恢复共同成立。本轮交付是审查和分批实施依据，尚未在目标远端完成这些验收。
