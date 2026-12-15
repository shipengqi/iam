# IAM 远端开发环境

准备日期：2026-11-30。目标机器：<ECS_PUBLIC_IP>（实际地址见本机 `deploy/ecs/test-env.env`，该文件不入库）。

基础服务、工具链、源码同步和下列构建检查已经完成。**IAM 的完整功能验收尚未通过**：原始 auth-service 在已初始化租户的数据库上仍因策略预热缺少租户上下文而退出。本次准备没有修复业务代码；后续 A1 已修复并验证该启动断点，本文保留准备阶段的原始记录与基线。

11-30 轮的实施与逐批验收已完成（A1～G 全部通过），历史过程文档已清理。本文记录环境及实际验证基线；常驻容器测试环境的使用方式见下文 2026-12-02 一节。

> **阅读顺序（2026-12-09）**：第 1～3 节保留 2026-11-30 建环境时的原始基线与失败记录，不代表当前状态；当前可用环境以「2026-12-02 常驻容器测试环境」及后续 ECS 部署记录为准。迁移数量、启动失败结论不要直接引用旧段落。

## 1. 连接与目录

本机已配置专用 SSH 密钥和配置文件。连接命令：

~~~sh
ssh -F $HOME/.ssh/iam_ecs_dev.conf -o BatchMode=yes iam-dev-ecs
~~~

该别名使用目标 IP 和 root 用户。本次准备只通过此 SSH 配置执行，没有使用本机阿里云 CLI 或 Workbench 云账号，也没有调整安全组。

| 路径 | 用途 |
| --- | --- |
| /opt/iam-dev/repo | 当前源码快照、架构文档、ADR 和审查报告 |
| /opt/iam-dev/compose.yml | 独立 Compose 项目 iam-dev |
| /opt/iam-dev/bin/iam-dev | 服务、构建、测试和程序运行入口 |
| /opt/iam-dev/bin/migrate.sh | PostgreSQL 迁移入口 |
| /opt/iam-dev/bin/verify-builds.sh | 依赖、构建、类型检查、默认 Go 测试和 vet |
| /opt/iam-dev/config/toolchain.sh | PATH、Go 缓存和 Go 模块代理 |
| /opt/iam-dev/config/services.env | 远端生成的数据库和 RabbitMQ 凭据 |
| /opt/iam-dev/config/runtime.env | 应用与基础设施测试配置 |
| /opt/iam-dev/config/seed.dev.json | 独立开发种子，含生成的临时管理员凭据 |
| /opt/iam-dev/config/bootstrap-admin-password | 临时管理员密码文件 |
| /opt/iam-dev/logs | 实际构建、迁移、测试、启动日志 |
| /opt/iam-dev/tools | 隔离安装的 Go、Node、pnpm |
| /opt/iam-dev/cache | Go 模块与构建缓存 |

配置文件权限均为 0600。真实凭据只在远端生成和保存，不在本文记录。没有同步本机 .env、私钥、.git、node_modules、.codegraph、graft 或本机私有目录。源码快照包含当前架构审查文档；00～07、ADR-0001～0011、领域术语及实施交接统一同步，具体文件以本次 SHA-256 对照为准。

远端目录是源码快照，**没有 Git 历史或远端配置**。后续开发前，可建立独立 Git 工作区或继续有选择地同步；应保留远端配置、工具、缓存和数据卷。不要直接用整目录覆盖来同步本机内容。

## 2. 实际工具与基础服务

服务器为 Alibaba Cloud Linux 3，x86_64，4 核，约 8 GB 内存，40 GB 磁盘。完成准备时磁盘约剩余 29 GB。

| 工具 | 实际版本 |
| --- | --- |
| Docker | 26.1.3，服务器预装 |
| Docker Compose | 2.27.0，服务器预装 |
| Go | 1.27.3 |
| Node.js | 24.11.1 |
| pnpm | 11.22.0，与根 package.json 一致 |
| git | 2.43.7 |
| TypeScript | 安装依赖解析为 7.0.2 |
| Vite | 安装依赖解析为 7.3.8 |

Go/Node 使用阿里云下载镜像，pnpm 使用 npm 镜像，Go 模块代理为 https://goproxy.cn,direct。Docker 使用服务器已有的镜像源配置，本次没有修改 Docker daemon 配置。

| 服务 | 容器 | 实际版本 | 主机绑定 | 检查 |
| --- | --- | --- | --- | --- |
| PostgreSQL | iam-dev-postgres-1 | 16.16 | 127.0.0.1:5432 | healthy；SQL 查询成功 |
| Redis | iam-dev-redis-1 | 7.4.12 | 127.0.0.1:6379 | healthy；PING 返回 PONG |
| RabbitMQ | iam-dev-rabbitmq-1 | 3.9.11 | 127.0.0.1:5672、127.0.0.1:15672 | healthy；原有 AMQP 集成测试通过 |
| MySQL | 可选 mysql profile | 配置为 mysql:8 | 127.0.0.1:3306 | 迁移已在独立验证库验证；业务 profile 尚未作为当前环境事实 |

RabbitMQ 的 3-management-alpine 标签实际拉取到 3.9.11；升级到选定的受支持版本及验证升级路径仍是部署准备事项。这里记录实际结果，不能按标签推断成 3.13。

实际拉取的镜像摘要：

~~~text
postgres@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d
redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe
rabbitmq@sha256:f393f1bfdf831f03c291cf9e1507e8924e78611cc163f9b7c4ee754d39c39b47
~~~

Compose 使用独立命名卷 iam-dev_pgdata、iam-dev_redisdata、iam-dev_rabbitdata。所有基础设施端口只绑定回环地址。没有向公网暴露数据库、Redis 或 RabbitMQ。

## 3. 数据库与种子

- iam：开发库；早期基线已执行当时的 **14 个 PostgreSQL up 迁移**并应用开发种子，后续新增迁移需按迁移入口补跑。PostgreSQL 目录没有独立的 000013 文件，不补造迁移。
- iam_verify：基础设施测试专用库，从初始化后的开发库复制，包含同样的结构和引导租户。E2E 使用这个库，不直接使用开发库。
- 开发种子使用租户 t-bootstrap、用户名 admin，保留示例种子的角色与应用配置，但将示例密码替换为远端随机凭据。密码只存于上述远端配置文件。

执行迁移：

~~~sh
/opt/iam-dev/bin/iam-dev migrate
~~~

迁移入口通过 PostgreSQL 容器内的客户端执行当前仓库 SQL，记录 schema_migrations。每份 SQL 与对应版本记录在同一事务中应用，已经应用的版本会跳过。此入口只迁移开发库 iam；后续新增迁移时，需另外更新验证库，不能假设旧快照自动跟随。截至 2026-12-09，仓库现有 **37 份 PostgreSQL 与 38 份 MySQL up 迁移**（PostgreSQL 无独立 000013）；MySQL 迁移已在独立验证库验证，但尚未接入当前业务 profile。

## 4. 常用操作

以下命令在远端执行：

~~~sh
# 启动基础服务并等待健康；查看状态；停止并保留数据
/opt/iam-dev/bin/iam-dev up
/opt/iam-dev/bin/iam-dev ps
/opt/iam-dev/bin/iam-dev stop

# 基础服务日志，例如 RabbitMQ
/opt/iam-dev/bin/iam-dev logs rabbitmq

# 构建三个后端可执行文件
/opt/iam-dev/bin/iam-dev build

# 进入已加载工具链和运行配置的 shell
/opt/iam-dev/bin/iam-dev shell
~~~

可选 MySQL 尚未启动。需要时执行：

~~~sh
docker compose --env-file /opt/iam-dev/config/services.env \
  -f /opt/iam-dev/compose.yml --profile mysql up -d --wait
~~~

应用运行入口均以前台方式运行，便于直接查看真实错误。分别在独立 SSH 会话中执行：

~~~sh
/opt/iam-dev/bin/iam-dev admin
/opt/iam-dev/bin/iam-dev worker
/opt/iam-dev/bin/iam-dev auth
/opt/iam-dev/bin/iam-dev pages
/opt/iam-dev/bin/iam-dev console
~~~

程序配置为回环地址：auth HTTP 8080，admin HTTP 8081，auth gRPC 18090，pages 5173，console 5174。console 的 .env.local 在远端由仓库的公开配置示例创建，使用 t-bootstrap 和 localhost 回调地址。

早期只进行了限时后端启动检查，检查后程序已停止；当前持续运行的是三个基础服务容器。当时的 auth 预热失败已在 11-30 轮修复，旧检查结论不再代表当前状态。

需要浏览器访问时，从本机建立隧道，不需要开放新的公网端口：

~~~sh
ssh -F $HOME/.ssh/iam_ecs_dev.conf -o BatchMode=yes \
  -N -L 8080:127.0.0.1:8080 -L 8081:127.0.0.1:8081 \
  -L 5173:127.0.0.1:5173 -L 5174:127.0.0.1:5174 iam-dev-ecs
~~~

localhost issuer、回调和隧道地址应保持一致；localhost 用于独立进程调试。当前常驻容器测试环境优先使用文末的 sslip.io 地址。

## 5. 实际验证结果与复跑命令

| 检查 | 结果 | 远端日志 |
| --- | --- | --- |
| Go workspace 依赖同步 | 通过 | go-dependencies.log |
| pnpm frozen-lockfile 安装 | 通过 | frontend-dependencies.log |
| Makefile GO_PKGS 构建 | 通过 | go-build.log |
| sdk-authorize 示例、proto 模块额外构建 | 通过 | 已单独执行 go build |
| 三个后端二进制构建 | 通过 | binaries-build.log |
| pnpm -r build | 通过 | frontend-build.log |
| console 配置创建后的构建 | 通过 | console-config-build.log |
| pnpm -r typecheck | 通过 | frontend-typecheck.log |
| Makefile 默认 Go 测试 | 通过；未设置基础设施测试环境变量的测试仍按原实现跳过 | go-tests.log |
| Makefile GO_PKGS go vet | 通过 | go-vet.log |
| PostgreSQL 14 份迁移 | 通过 | migrations.log |
| 原有 TestBumpPolicyVersionAgainstDB | 通过，真实 PostgreSQL 验证并发递增 | postgres-integration.log |
| 原有 TestRabbitMQIntegration | 通过，真实发布与消费 | rabbitmq-integration.log |
| Makefile test-e2e | 通过：WebAuthn、OIDC federation、中国社交提供方、SCIM 的原有测试 | e2e-tests.log |
| admin-apiserver 限时启动 | 应用种子并启动；随后由检查超时正常停止 | admin-startup.log |
| worker 限时启动 | 连接 RabbitMQ 并启动；随后由检查超时正常停止 | worker-startup.log |
| auth-service 限时启动 | **失败，退出码 1** | auth-startup.log |

总体构建退出码保存在 /opt/iam-dev/logs/build-status.txt。469 份 Go/TypeScript/SQL 源码与同步快照的 SHA-256 对照一致，没有修改这些源码。

复跑构建检查：

~~~sh
/opt/iam-dev/bin/iam-dev verify
cat /opt/iam-dev/logs/build-status.txt
~~~

2026-11-30 交接复核：verify-builds.sh 将每项退出码写入 build-status.txt，但 run_check 总是返回 0，脚本最终返回值不汇总各项失败。必须逐项确认 exit=0、检查对应日志和 skip；不能把 iam-dev verify 返回 0 当作全部通过。该入口不加载 runtime.env，还会覆盖同名历史检查日志，复跑前保留所需原始证据。

复跑原有 AMQP 和基础设施 E2E：

~~~sh
/opt/iam-dev/bin/iam-dev mq-test
/opt/iam-dev/bin/iam-dev e2e
~~~

前者使用真实 RabbitMQ；后者通过独立 iam_verify DSN 和真实 Redis 运行仓库已经存在的 E2E。这些测试主要直接装配模块/处理器，不等同于完整 auth/admin/浏览器进程链路的验收，也不能证明外部身份提供方或邮件、短信服务已经接通。

单独复跑 PostgreSQL 并发递增测试：

~~~sh
/opt/iam-dev/bin/iam-dev shell
export TEST_PG_DSN="$E2E_DB_DSN" TEST_DB_DRIVER=postgres
cd /opt/iam-dev/repo/apps/admin-apiserver
go test ./internal/policychange -run TestBumpPolicyVersionAgainstDB -v -count=1
~~~

## 6. 尚需解决与后续验收

auth-service 原样复现以下错误：

~~~text
policy snapshot warmup failed
warm up tenant t-bootstrap: db: tenant context missing
~~~

这与启动与租户准入审查中的缺陷一致。应先修复生产装配路径并增加真实种子启动验证，然后再按部署验收计划打通浏览器登录、OIDC 回调、管理面 gRPC 鉴权、数据范围和撤销链路。

本次未安装 Kafka/MongoDB，未运行 MySQL 验收、浏览器 E2E、真实短信/邮件/外部 IdP 接入、TLS/mTLS 或多副本测试；没有修复或绕过审查报告中的业务缺陷。远端已有环境可以用于后续逐项修改与验证。

## 7. B1 后的环境增量（2026-11-30）

B1 指定范围已验证。上文准备阶段的版本与失败记录保留。

- iam、iam_verify 更新到 `000016_identity_lifecycles`，各 15 条 PG 迁移，两库分别更新并核对。
- MySQL profile 本批启用，实际 8.0.27；独立 iam_b1_migration 完整 16 条 SQL 迁移及模型验证通过，未接为业务服务 profile。镜像维护/固定仍归 G。
- 长期 TOTP/恢复批次使用数据库；runtime.env 新增受限 `MFA_ENCRYPTION_KEY`，标准 Base64 编码的 32 个随机字节，无明文回退。原/新增配置与两库备份在 `/opt/iam-dev/backups/B1-20261130T083758Z/`，不得打印或上传。
- 三个正式二进制已重建；auth HTTP 与 gRPC SERVING 通过后由 timeout 停止。结束时无业务进程，四项基础服务运行。
- 日志在 `/opt/iam-dev/logs/implementation/B1-20261130T083758Z/`；恢复与验证使用独立库。B1 不代表完整 MFA/刷新恢复、平台授权、组织隔离、真实 RP/浏览器或完整 IAM 验收完成。

## 2026-11-30 B2 环境增量（20:27 GMT+8）

B2 主体 f7f7c44、正式进程测试 13d257a 已同步，45 文件 SHA-256 一致。新增 000017 后 iam/iam_verify 各 16 条 PG 迁移，PG iam_b2_migration 为 16 条、MySQL iam_b2_migration 为 17 条；MySQL iam 尚未成为正式业务 profile。此前的环境数据/检查记录按当时基线保留。

独立 operator 命令 platform-bootstrap 已构建，创建 p-platform（code platform-control）及 p-platform-admin（username platform-admin），平台授权独立于业务 roles。密码在远端 /opt/iam-dev/config/platform-admin-password 和备份，均 0600；没有上传或打印。重复 bootstrap 拒绝覆盖，平台默认强制 MFA、关闭注册/password grant，完整首登绑定仍属 C2。

B1 数据、原配置/二进制及覆盖前源码备份在 /opt/iam-dev/backups/B2-20261130/。iam_verify 的 B1 dump 已恢复到独立 iam_b2_backup_restore（15 条迁移）。SQL 及模型测试使用独立 B2 库，正式 auth/admin 授权验收两次通过后已 SIGINT 停止；worker 未运行，四项基础容器 healthy，无故障开关或临时测试身份/grant 残留。日志在 /opt/iam-dev/logs/implementation/B2-20261130/。下一批 B3 的一致快照/UoW/outbox 与普通权限即时收回尚未实现。

## 2026-12-01 G 环境增量（16:15 GMT+8）

G 指定外部 profile 已验收。41 个变更文件与 `d1fbe6e` SHA-256 一致；三个正式二进制与 pages/console 静态产物重建。覆盖前源码、二进制与 PG/MySQL dump 在 `/opt/iam-dev/backups/G-20261201/`（0600）。

验收期间临时运行 `iam-g-proxy`（nginx:alpine，回环 8443/8444，自签证书 SAN 为 localhost/127.0.0.1）与独立 auth/admin/worker 进程；auth 外部 issuer 为 `https://localhost:8443`，显式 `COOKIE_SECURE=true` 与外部 CORS 白名单。静态产物放在 `/opt/iam-dev/g-profile/static`，运行配置在同目录 `config/*.json` 与 `nginx.conf`，日志在 `/opt/iam-dev/g-profile/logs/`。验收后容器与进程已停止/移除，端口释放；基础四容器 healthy。临时 RP 与本轮浏览器 SSO 会话键已清理，先前批次保留的 `iam:sso:*` 键未删除。

迁移未新增：PG `iam`/`iam_verify` 各 22 条，MySQL 仍只有独立验证库。RabbitMQ 3.9.11 的受维护版本固定尚未完成；公网域名/CA、K8s、gRPC mTLS、Kafka broker、MySQL 业务 profile 与真实外部提供方仍非当前环境事实。

## 2026-12-02 常驻容器测试环境（sslip.io）

用户决定把本机 ECS 作为常驻测试环境，后续代码改动都要部署到服务器，且服务用 Docker 容器、在 ECS 上构建。实现见 `deploy/ecs/`（Compose、nginx 模板、部署脚本），当前 6 个容器 `restart: unless-stopped`，公网 443 已由用户放行。

| 用途 | 地址 |
|---|---|
| 登录页 / pages | https://iam.<ECS_PUBLIC_IP>.sslip.io/ |
| 管理控制台 | https://console.<ECS_PUBLIC_IP>.sslip.io/ |
| OIDC Discovery | https://iam.<ECS_PUBLIC_IP>.sslip.io/.well-known/openid-configuration |

`sslip.io` 是免费公共 DNS：域名中内嵌的 IP 会被解析回该 IP，因此不需要自有 DNS；它不是我们控制的正式域名，证书为 ECS 上生成的自签证书，浏览器须忽略告警。该地址用于测试，**不等同于公网域名/CA 或 ICP 备案验收**；长期正式公网服务应换自有域名并完成备案，或使用境外节点。

公网验证（2026-12-02 08:54–09:00 GMT+8）：TCP 443 可达；pages/console 200；`/config.json` 的 issuer 为 `https://iam.<ECS_PUBLIC_IP>.sslip.io`；Discovery issuer 一致；未登录访问 `/api/v1/apps` 返回 401。

### 从本机部署最新代码

```sh
deploy/ecs/deploy.sh
```

脚本会 tar-over-SSH 同步源码（ECS 未装 rsync）、在 ECS 上构建 auth/admin/worker/pages/console 镜像、生成 `/opt/iam-dev/ecs-test/` 下的 runtime/frontend 配置与自签证书、幂等更新 `pages-web`/`console` 回调、执行迁移并重启 Compose 栈，最后在 ECS 回环做 healthz 检查。

只想发布某个服务时，可指定服务列表；部分发布仍同步源码，但跳过配置重写、OAuth 登记、迁移和全量 up，只构建并重启目标容器：

```sh
deploy/ecs/deploy.sh --services pages-web
# 也可写 --services pages、--only pages-web，或在 test-env.env 中设置 IAM_ECS_SERVICES=pages-web
```

服务别名：`pages-web|pages`、`auth-service|auth`、`admin-apiserver|admin`、`worker`、`console`、`proxy`，多个用逗号分隔。

### 换服务器

先复制示例配置，再修改其中 SSH、目标 IP、域名、远端目录和基础设施容器名：

```sh
cp deploy/ecs/test-env.env.example deploy/ecs/test-env.env
deploy/ecs/deploy.sh
```

`test-env.env` 是本机私有配置，不提交 Git。关键变量：`IAM_ECS_SSH_CONFIG`、`IAM_ECS_SSH_ALIAS`、`IAM_ECS_REMOTE_REPO`、`IAM_ECS_REMOTE_DEPLOY`、`IAM_ECS_PAGES_HOST`、`IAM_ECS_CONSOLE_HOST`、`IAM_ECS_HTTPS_PORT`、`IAM_ECS_NETWORK`、`IAM_ECS_DB_HOST`、`IAM_ECS_REDIS_HOST`、`IAM_ECS_RABBITMQ_HOST`、`IAM_ECS_TENANT`。新域名的 sslip.io 主机名必须内嵌新服务器公网 IP，且新服务器安全组需放行对应 HTTPS 端口。

### 测试环境登录账号

| 项目 | 值 |
|---|---|
| 租户 | `t-bootstrap` |
| 用户名 | `admin` |
| 密码 | 远端随机生成，仅存于 `/opt/iam-dev/config/bootstrap-admin-password`（0600） |

从本机读取密码（不要把密码写入文档、Git 或日志）：

~~~sh
ssh -F $HOME/.ssh/iam_ecs_dev.conf iam-dev-ecs \
  'cat /opt/iam-dev/config/bootstrap-admin-password'

ssh -F ./.ssh/iam_ecs_dev.conf iam-dev-ecs \
  'cat /opt/iam-dev/config/bootstrap-admin-password'  
~~~

该账号用于上述 pages/console 测试环境。平台引导账号 `platform-admin` 的密码另存于 `/opt/iam-dev/config/platform-admin-password`（0600），只在需要平台治理能力时使用。

2026-12-06 修复引导账号邮箱阻断：示例种子不再为 `admin` 填写
`admin@bootstrap.local` 占位邮箱；ECS 已有引导账号和开发种子的同一占位地址也已清除。
默认邮箱验证策略仍开启；首次设置使用用户名和原密码登录，配置真实邮件服务后再绑定并验证邮箱。

初始化与登录授权复审已完成（2026-12-06）。
部署现默认运行独立数据库的完整链路检查，包含默认种子初始化、授权、刷新、权限失效、
SSO 关闭、MFA 首登与退出；失败时部署命令返回非零。浏览器复验使用
pnpm --filter @iam/console-web test:e2e:ecs，不替换实际 API 或运行配置。

## 配置字段加密密钥（2026-12-13 起为启动前置条件）

`auth-service`、`admin-apiserver`、`worker` 启动时校验 `IDP_ENCRYPTION_KEY`：`APP_ENV` 不是
`dev`/`test` 时缺失即退出，不再把 OIDC 签名私钥、IdP 与 Webhook 凭据写进库里的明文。
本环境按 prod 标签运行，因此 `runtime.env` 必须补充该键：

~~~sh
# 生成 32 字节随机密钥（标准 Base64），只写入 0600 的 runtime.env，不回显
openssl rand -base64 32 > /opt/iam-dev/config/idp-encryption-key
chmod 600 /opt/iam-dev/config/idp-encryption-key
printf 'IDP_ENCRYPTION_KEY=%s\n' "$(cat /opt/iam-dev/config/idp-encryption-key)" \
  >> /opt/iam-dev/config/runtime.env
~~~

密钥一旦写入不可更换（换键等于让既有密文不可解）。本地开发可用 `APP_ENV=dev` 省略该键，
或使用 `secret.DevKeyBase64` 的固定值；两者都不能进入生产环境。

若某个历史部署曾把任意口令当密钥使用（旧实现用 SHA-256 兜底），切换到合法 32 字节密钥后，
用旧口令加密的密文不可解，需在管理台重新保存这些 IdP 提供方与 Webhook 签名密钥。
