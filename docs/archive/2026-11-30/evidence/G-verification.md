# G 验收证据（2026-12-01）

源码提交：`d1fbe6e`（外部 HTTPS profile、运行配置、Chart/连接配置），`42e3f19`（F2 生产用例等待终态）。分支 `implementation/2026-11-30`，未推送。契约见 [G-DEPLOYMENT-CONTRACT.md](../../../contracts/G-DEPLOYMENT-CONTRACT.md)。

## 本机检查

| 命令 | 结果 |
|---|---|
| `make test` | 全仓 Go 测试通过 |
| `make lint` | `go vet` 全部列明包通过 |
| `git diff --check` | 无输出 |
| `pnpm -r typecheck` / `pnpm -r test` | 5 个工作区包通过；pages 8 tests、console 32 tests，新增运行配置用例包含失败回退 |
| `helm lint deploy/helm/iam`（默认、values-private、values-saas） | 3 次均 `0 chart(s) failed` |
| `helm template g-test ... -f values-private.yaml --set ingress.tls...` | 渲染 13 个资源；含 console Deployment/Service/Ingress host、CORS、Cookie、WebAuthn、PAGES/REDIS/Kafka 配置；无旧 `COOKIE_DOMAIN`，Secret 含两个加密键 |

## 远端同步与构建

- SSH `iam-dev-ecs` 可用；同步前基础容器四项 healthy，无业务进程。
- 备份 `/opt/iam-dev/backups/G-20261201/`：覆盖前 repo、三个旧二进制、PG `iam`/`iam_verify` 与 MySQL `iam_c4_migration` dump（0600）。
- 同步前对 41 个变更路径与 `c4236db` 基线逐文件 SHA-256 比较：`baseline-mismatches=0`；同步后按 `d1fbe6e`：`checked=41 mismatches=0`。
- `/opt/iam-dev/bin/iam-dev build` 退出 0；pages/console `pnpm --filter ... build` 退出 0。二进制摘要在 `/opt/iam-dev/logs/implementation/G-20261201-binaries.sha256`。

## 外部 HTTPS profile

- 自建 `nginx:alpine` TLS Terminator `iam-g-proxy`，自签名证书 SAN 含 `localhost`/`127.0.0.1`，监听回环 8443（pages + auth）与 8444（console + admin）。
- 正式 auth/admin/worker 独立进程运行；auth 使用 `AUTH_ISSUER=https://localhost:8443`、`COOKIE_SECURE=true`、外部 CORS 白名单；对外 Discovery 返回 `https://localhost:8443/oauth2/authorize` 等地址。
- 静态构建产物从 `/opt/iam-dev/g-profile/static` 挂载（修复 repo 父目录权限导致的 403），`/config.json` 返回正确的外部 issuer/client。
- 验收时提高 `RATE_LIMIT_LOGIN/TOKEN=1000` 以让连续矩阵不共享登录桶；worker 使用 `WEBHOOK_ATTEMPTS=1`、`MQ_RETRY_DELAYS_MS=5000,10000`，与 F2 既有验收一致。

## 正式进程矩阵（经 HTTPS 代理）

脚本 `/tmp/g-verify.sh`，结果日志 `/opt/iam-dev/g-profile/logs/verify-accepted-1.log` 与 `verify-accepted-2.log`；两次完整运行均 `G_VERIFY_FAIL=0`：

| 用例 | 结果 | 关键证据 |
|---|---|---|
| `TestC1ProductionIndependentRP` | PASS ×2，public/confidential 子用例均 PASS | 外部 issuer 下真实账密登录、独立 RP Discovery/code/nonce/state/userinfo/refresh、管理用途/audience/当前 client 拒绝 |
| `TestE1ProductionClientLogin` | PASS ×2，两个客户端类型均 PASS | 新注册应用经外部 HTTPS 完成 PKCE/code/userinfo；停用后登录拒绝 |
| `TestE2ProductionLogout` | PASS ×2 | 两个会话只见来源 sid 失效；登记 RP 收到稳定 jti 的签名通知与重试 |
| `TestF1ProductionAuditFromLogin` | PASS ×2 | 真实登录产生 confirmed outbox + 带 actor/target/outcome 的审计行 |
| `TestF2ProductionDeliveryAndCheckpoint` | PASS ×2 | `ok_hits=1 fail_hits=2 chain_sequence=1`；成功 Webhook 不因另一目标失败重发；检查点可验签 |

全部用例无 SKIP。脚本通过 `SSL_CERT_FILE` 信任本地自签证书；`C1_ADMIN_URL=https://localhost:8444` 走管理端代理。

## 真实浏览器检查

本机经 SSH 隧道访问 `https://localhost:8443/` 与 `https://localhost:8444/`，使用 Chrome 158（`agent-browser`，忽略本地自签证书错误）：

1. pages 页面加载同源 `/config.json`，显示 `t-bootstrap` 和注册后的 `g-browser-rp`；登录表单提交成功，Cookie 为 `iam_sso`，属性 `domain=localhost`、`path=/`、`httpOnly=true`、`secure=true`、`sameSite=Lax`，无父域 `Domain`。
2. 以已建立的 SSO 会话访问 `/t/t-bootstrap/oauth2/authorize`，浏览器被重定向到登记的 `https://localhost:8443/?code=...&state=...`；在浏览器内用 sessionStorage 中的 PKCE verifier 调用 token 端点，返回 `status=200`、`token_type=Bearer`、含 access/id token（令牌值未写入日志/文档）。
3. console 页面加载同源 `/config.json`（`loginBase/authBase=https://localhost:8443`），UI 正常渲染；浏览器内 `GET /api/v1/apps` 经 8444 代理返回 401，证明未持有 token 时管理面拒绝。
4. 浏览器检查结束后关闭 daemon；原始结论写入远端 `/opt/iam-dev/g-profile/logs/browser-results.txt`。

浏览器用例使用临时公共 RP `g-browser-rp`（redirect 8443/8444），验收后已从 `iam.apps` 删除（剩余 0）。

## 失败、修正与残留

- 首次矩阵 404/TENANT_NOT_FOUND：测试夹具 DSN 指向 `iam_verify`，而正式进程使用 `iam`；改为 `B1_DB_DSN=$DB_DSN`、`F2_PROD_DB_DSN=$DB_DSN` 后通过。
- 随后 429：连续矩阵共享 Redis 登录桶；验收进程显式提高限额后通过，正式部署默认仍为 login=10/token=60。
- WebAuthn 以 IP 作 issuer 时拒绝 RPID；改为 `https://localhost:8443` 并配置 `WEBAUTHN_RP_ID=localhost`，与证书 SAN 一致。
- F2 首轮把 `pending` delivery 判成失败，改为等待终态（`42e3f19`）；次轮因 worker 立即重试使失败目标变成 `succeeded`，恢复 F2 既定退避配置后通过。
- Nginx 挂载仓库 dist 时父目录不可被容器用户遍历，复制静态产物到 `g-profile/static` 并赋读权限后 200。
- 迁移状态未变：PG `iam`/`iam_verify` 各 22 条；MySQL `iam_c4_migration` 保持原有验证库，业务 profile 未接线。浏览器产生的本轮 SSO 会话键已删除；`iam:sso:*` 剩余 91 个为先前批次保留数据，不是本轮残留。
- 结束时 TLS 容器已移除，auth/admin/worker 已 TERM 停止，8080/8081/18090/8443/8444 均无监听，四个基础容器 healthy，无故障开关。

## 未覆盖

真实公网域名/CA/云代理、K8s 集群内实际 Ingress 与 Secret 注入、mTLS gRPC、真实第三方 IdP/邮件/短信、Kafka broker、MySQL 业务 profile、多副本高可用与全量 IAM 功能矩阵均不在本批证据范围内。
