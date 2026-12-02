# C1 指定协议批次验收

开始日期：2026-11-30；续接及验收日期：2026-12-01（GMT+8）。本机分支 implementation/2026-11-30，接手提交 3074708，业务提交 **03e2fff9d511856d537a4e1bdeced5b81dfd81ca**。C1 的指定协议边界已验收；完整 IAM、C2～G 未因此完成。

## 实现与源码

52 个业务代码、测试、SQL 和验证脚本文件逐项 SHA-256 与 ECS 一致，见 [源码清单](C1-source-manifest.json)。源码以本机 Git 为准；ECS 为构建和真实依赖运行快照。原源码、配置和三个 B3 二进制保存在 /opt/iam-dev/backups/C1-20261130/。

- Discovery/Token/Userinfo 使用标准顶层对象；业务 /api/v1 保留 envelope。标准错误、敏感响应缓存头、编码的成功/失败 state 一并修正。
- 受控根地址生成固定身份域 issuer /t/{tenantID}，签发和验证一致。原身份域与管理目标分别处理。
- 当前客户端策略集中读取完整回调集合、类型/认证方式、secret_hash、grant、scope、资源和状态；public/none 与 confidential/client_secret_basic 均要求 PKCE S256。
- Access 有 at+jwt/access 用途、client_id、scope、资源 audience；ID 的 audience 为 RP。管理 RPC 使用服务器配置的目标，Userinfo 使用固定目标，拒绝用途/目标混用。
- code/refresh 保存原授权事实，错误 client/secret/PKCE 或当前 grant/scope/resource/回调策略在消费前拒绝。再次轮换不丢原 scope/resource/回调，缺失原事实的旧凭据不补造绑定。
- Userinfo 按当前用户和获准声明返回资料；不默认带角色/组织，不假定联系方式已验证。当前客户端、租户、账号、代际和撤销状态继续校验，权威故障保持 503。
- JS/console/Go SDK 改为标准协议；console 保存独立 nonce，RP 验证签名、issuer、audience、有效期、原 nonce。联邦 OIDC 适配器也绑定原 nonce，并比较 Userinfo sub 与已验证 ID Token 主体。

具体接入规则见 [C1 契约](../../../contracts/OIDC-C1-CONTRACT.md)。新增字段的默认值只允许 Userinfo 资源，不按旧客户端或角色名称补管理能力。

## 本机检查

make test、受影响 Go 模块 go vet、git diff --check 均退出 0。SDK JS/React、console、pages 的类型检查通过；JS 23 tests、React 39 tests、console 29 tests 通过。原有真库/进程用例在本机仍按既有环境要求跳过；下述指定 ECS 用例均实际执行，无跳过。

本机原始失败保存在 /tmp/iam-c1/baseline-tests.log：身份域 Discovery 未注册、Token 错误仍为 envelope、 malformed verifier 被接受。后续 fixture/契约修正及最终日志保留在同目录。

## ECS 指定验证

环境：PostgreSQL 16、MySQL 8、Redis 7；正式 auth 两副本、正式 admin。基础 RabbitMQ 继续运行，worker/relay 未启动。远端证据根目录为 /opt/iam-dev/logs/implementation/C1-20261130/。

| 问题/用例 | 实际结果 |
|---|---|
| P1-01 / O01 的 C1 部分 | 独立 Zitadel RP 完成身份域 Discovery、PKCE code、ID 验证和 Userinfo；Go SDK refresh 成功。public/confidential 各两次。logout 属 E2 |
| P1-02 / O02 | 从正式密码/SSO/code 流取得的 ID 和 Userinfo audience Access 调管理 API 均 401；登记管理 audience 的 Access 通过认证、无角色为 403；停用 client 后 401 |
| N09 / O03、O04 | 两个登记回调实际允许；错误 secret/PKCE/client 拒绝；同源未登记、fragment 等按精确规则拒绝 |
| N10 / O05 | 含 &、/、#、空格、中文的 state 保留；已有合法查询参数保留；console 错 state 不换 Token；RP 错 nonce 拒绝 |
| O12 | 正式 Userinfo 返回当前 sub/资料；openid-only 不扩成 profile；无默认角色、组织或虚假 verified 声明 |
| O13 | 正式进程下收窄 scope、两类 grant、resource 或回调均拒绝 refresh；恢复原配置后同一旧 refresh 仍可正常消费；client 停用阻断后续 refresh/访问 |
| 原代际回归 | PG/MySQL 的 B1 原代际用例各执行两次通过；旧 code/refresh 不补新 cv |
| 503 与隔离 | 真库客户端读取故障保持 503；冲突 tenant context 拒绝；资源 verifier 状态故障与凭据拒绝区分 |
| B3 回归 | 两个正式 auth 在 TTL/对账 3600 秒、必要事件未投递时，权限/绑定收回立即生效；正式 admin 同次写结果恢复不重复版本。两次通过 |
| A2 限流回归 | 真实 Redis，路由前注册、阈值 2 的第三次 429、跨实例共享计数，count=2 全部通过 |
| 联邦 OIDC 协议 | 默认 scopes 也传原 nonce；错误 nonce、缺失 ID、Userinfo 主体不同拒绝。签名模拟 IdP 的 PG/Redis E2E 两次通过；不冒充真实外部 IdP/C4 验收 |

复现入口（加载既有 toolchain/runtime/services 配置，不打印凭据）：

~~~sh
bash scripts/verify-c1-migrations.sh postgres /opt/iam-dev/logs/implementation/C1-20261130/migrations
bash scripts/verify-c1-migrations.sh mysql /opt/iam-dev/logs/implementation/C1-20261130/migrations
python3 scripts/verify-c1-models.py /opt/iam-dev/logs/implementation/C1-20261130/models-03e2fff
bash scripts/verify-c1-production.sh /opt/iam-dev/logs/implementation/C1-20261130/production-accepted
go test github.com/iam-platform/iam/apps/auth-service/internal/federation \
  -run '^Test(C1FederatedOIDCRejectsWrongNonceMissingIDAndSubjectMismatch|OIDCFederationRoundTrip|E2EFederationOIDCWithRealInfrastructure)$' -v -count=2
~~~

正式 C1 矩阵的进程环境显式设置 login/token 限额 1000，以容纳同窗口内多次 authorize；真实 limiter 仍装配，A2 小阈值矩阵单独验收。runtime.env 未修改。主要日志：models-03e2fff/、production-accepted/、federation-accepted.log、a2-limiter-regression.log、build-accepted.log。

## 迁移和恢复

新增 000019_oidc_client_policy，两库均演练已有库升级、晚期 UPDATE 故障、恢复、重复执行、直接重放 SQL 和空库初始化。PostgreSQL 失败同事务回滚；MySQL DDL 按受限 dump 恢复后重新升级。两库均保留明确配置的资源缩减；down 拒绝丢弃客户端安全事实。

- PG iam、iam_verify、iam_c1_migration 各 **18 条**迁移；保留原缺 000013 的事实。
- MySQL iam_c1_migration **19 条**；MySQL iam 业务 profile 仍未接线，本批未声称完整 MySQL 正式服务验收。
- iam/iam_verify 的原 dump 在受限备份目录。iam_verify 原 dump 恢复到独立 iam_c1_backup_restore，通过且为 **17 条**迁移。

## 原始失败和结束状态

原始失败证据未覆盖。首次 SQL fixture 漏 allowed_origins 被真实 JSON 列拒绝，已修正；第二回调错误沿用第一回调查询断言，已按各自登记 URI 修正；默认共享 login 桶因包含 authorize 在第二次密集运行触发 429，改为明确测试进程覆盖，并单独复跑 A2 小阈值。最终指定矩阵均通过。

最终状态见 [记录](C1-final-state.json)：四个基础容器 healthy；两个 auth/admin 正常 TERM 退出 0，worker 未启动，无故障开关。SQL 测试租户/账号/apps/outbox/operation、平台测试 apps 和 Redis 测试 namespace 均剩余 0；原平台 root 账号及 1 份 grant 保留。三个二进制摘要同时记录。

## 未完成边界和续接

C2 统一真实认证上下文、首登 MFA/受限恢复/非 SSO 事务；C3 明确撤销及刷新条件提交/结果回取；C4 明确外部绑定/JIT/邮箱规则；D 数据范围/委派；E 应用/账号管理与完整登出；F relay/审计；G 真实浏览器和最终部署仍按原计划实施。本批的读取预检不能代表跨存储提交或完整刷新恢复已经完成。

下一步先读取 ADR-0008/0009 与专题 03，从真实密码、TOTP、安全密钥/UV、旧 SSO 保证和受限首登事务补 C2 用例。
