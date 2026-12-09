# 初始化与认证授权链路复审

> **归档（2026-12-09）**：本轮复审与修复已完成，以下内容只读；当前环境操作说明见 [REMOTE-DEV-ENV.md](../../REMOTE-DEV-ENV.md)，当前待办见 [TODO.md](../../TODO.md)。

日期：2026-12-06。范围：默认种子、独立平台初始化、ECS 部署顺序、托管登录、
OIDC 授权码/Refresh、管理接口鉴权、SSO 关闭、MFA 首登和退出。

验证结论：修复已部署到 ECS；当前快照的真实 SQL、隔离服务链路及实际浏览器检查通过。

## 发现及修复

| 问题 | 原来的后果 | 修复 |
|---|---|---|
| 引导 admin 填入未验证的占位邮箱 | 密码正确也进入邮箱验证，未配置 SMTP 时无法完成首次设置 | 示例及 ECS 引导账号清除占位邮箱；普通账号邮箱验证策略保留 |
| 示例 console 未登记管理 audience | 干净库上登录后授权返回 invalid_target；历史 ECS 的客户端登记掩盖问题 | 示例种子显式声明 openid/profile 和 iam-admin，测试覆盖真实授权码流 |
| 种子没有退出回调字段 | 单靠种子创建的客户端无法完成登记回调的退出 | seed 支持 post_logout_redirect_uris，示例与全栈夹具显式登记 |
| 平台初始化及平台账号创建仍只接受原始 bcrypt | 当前密码模块产生的 SHA-256+bcrypt / Argon2id 哈希被拒绝，平台初始化失败 | 哈希格式校验归 passwordhash.IsValid 所有，两处平台写入统一使用；验证真实 SQL 初始化 |
| 种子只检查密码哈希非空 | 错误哈希可成功初始化，直到登录时才发现凭据无法使用 | 预先拒绝不支持或损坏的哈希，不打印凭据 |
| ECS 在迁移、建租户之前登记客户端 | 新数据库缺表或租户，首次部署中断；在已初始化库上不显现 | 迁移 → admin --initialize-only → 登记部署回调 → 启动；初始化不依赖 auth 服务连接 |
| 租户 Discovery 的 introspection_endpoint 未挂载 | 按 Discovery 集成的资源服务请求得到 404，无法做 Token introspection | 挂载租户路径并复用既有调用方认证与限流；测试从 Discovery 读取地址后实际请求 |
| 种子无法声明组织成员关系 | 组织角色授权要求有效成员，包含组织授权的初始化失败 | 增加显式 memberships，先建成员再绑定组织角色；重放保留已结束成员和已撤销授权 |
| 给已有租户补充种子数据未递增策略版本 | 运行中的 auth 可能继续使用补充前的授权快照 | 新增数据与权威策略版本递增同事务提交；无新增数据的重放不递增版本 |

组织级种子授权需同时声明成员关系，例如：

~~~json
{"memberships":[{"tenant":"bootstrap","user":"admin","org":"root"}]}
~~~

user 引用用户名，org 引用组织 code，id 可省略。成员和角色授权是两份明确事实；
种子不负责重新加入已结束的成员，也不恢复已撤销的授权。默认控制台管理员使用
租户级角色，不需要依赖组织成员关系才能完成首次登录。

## 验证方法

部署默认执行 scripts/check-bootstrap-chain.py。它使用 ECS 当前镜像、当前全部
PostgreSQL 迁移及示例种子，创建独立数据库、独立 Redis 和临时业务容器。
为测试生成独立密码，不读取或修改业务库账号。正常结束及测试失败时均清理资源。

检查包含：auth 先于租户初始化启动、独立初始化、重复初始化不重置密码、默认 admin
登录、租户 Discovery、管理 audience 授权、PKCE 换码、真实 admin→auth gRPC 鉴权、
Refresh、重启后继续访问、SSO 关闭的一次性授权事务、首次 TOTP 绑定及管理访问、
登记退出回调与退出后旧 Access Token 拒绝。

拒绝路径包含：错误密码、未验证邮箱、普通登录用户无管理权限、匿名管理请求、
跨租户请求、授权码重放、角色授权撤销后的已有 Token、账号暂停后的已有 Token。
权限/账号状态变化由独立库内的受控 SQL 夹具模拟，以验证权威读取和即时失效；
不修改正在使用的 admin 权限或策略。

--go-tests 额外在同一独立数据库运行平台初始化和 seed 的真实 SQL 测试，覆盖
回滚、重复执行、客户端资源及退出回调持久化。默认 Go 测试未配置数据库时会跳过
这些测试，不能单凭默认测试通过宣称已验证从零初始化。

浏览器入口：pnpm --filter @iam/console-web test:e2e:ecs。使用 ECS 实际静态页面、
配置、后端和 OIDC，无 API mock，检查登录、刷新页面、退出、再次登录。凭据通过
环境变量或受控 SSH 文件读取，不写入仓库；浏览器 trace、视频和截图关闭。

## 复跑

~~~sh
go test ./apps/auth-service/... ./apps/admin-apiserver/... ./packages/go/platform/...
pnpm --filter @iam/sdk-js test
pnpm --filter @iam/sdk-react test
pnpm --filter @iam/pages-web test
pnpm --filter @iam/console-web test
pnpm --filter @iam/console-web test:e2e:ecs
ssh -F /Users/C5406922/.ssh/iam_ecs_dev.conf -o BatchMode=yes iam-dev-ecs \
  'python3 /opt/iam-dev/repo/scripts/check-bootstrap-chain.py --go-tests'
~~~

ECS 部署门禁默认为 IAM_ECS_VERIFY_BOOTSTRAP=1。检查失败时部署命令返回非零，
不会将代理 /healthz 的固定 200 当作认证授权验收。当前配置只针对文档中的 ECS
测试环境，依赖已准备好的基础服务、运行配置和种子文件；不负责创建一台空白云主机。

## 范围边界

真实邮件收件、外部身份提供方、真实设备 Passkey 及多副本故障恢复仍需其对应外部
环境验收，参见 docs/email-delivery-acceptance.md 和 docs/TODO.md。本次验证的是
初始化及核心登录授权链路，不据此承诺所有外部集成都已验收。

平台域和业务租户继续独立：业务租户的 admin 不获得平台权限。平台域密码哈希和
授权初始化用真实 SQL 验证；首次 MFA 的完整 HTTP 链路在独立业务租户开启同一
强制策略后验证，不代替独立平台控制台配置或真实平台账号的浏览器验收。
