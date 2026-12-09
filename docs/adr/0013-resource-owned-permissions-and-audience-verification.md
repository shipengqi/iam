---
status: accepted
date: 2026-12-09
decision_source: architecture-review-2026-12-09
---

# 权限点归属资源方、scope 参与判定与 audience 域名验证

IAM 管理面的权限点与第三方应用声明的业务能力长期混在同一套语义里：`apps.scopes` 是自由字符串，`/api/v1/introspect` 是自定义 envelope，业务 scope 只是 token 声明而不参与授权，resource audience 则靠静态白名单。结果是「注册一个 scope 就仿佛获得了能力」「浏览器持有资源端 secret」「攻击者可注册他人域名作为 audience」。本决策把三件事拆回各自的权威源。

- **权限点归属资源方**：应用通过 `PUT /api/v1/apps/:appID/permission-points` 自助声明能力目录，存 `app_permission_points`；清单全量替换、幂等、消失即 deprecated。注册只声明能力，不授予任何人。IAM 管理权限仍由 `admincontract.Route` 显式声明并经 proto 字段传递。
- **scope 参与授权**：业务 scope 与权限坐标由唯一 `scopecheck` 模块解释。带业务 scope 的 token 在 `Authorize` 中必须覆盖目标坐标，否则 `SCOPE_INSUFFICIENT`；签发时按主体实际 RBAC 权限求交集，OIDC 内建 scope 与 IAM 内建 `console:admin` 保留。业务 scope 必须来自应用 active 权限点目录，未注册即 `invalid_scope`。
- **audience 通过域名验证开放**：业务 resource identifier 不再走静态白名单。应用用 RFC 9728 well-known 端点回显 IAM 一次性挑战值，IAM 校验 `resource` 逐码点精确相等后写入 `app_verified_domains`。只允许 HTTPS 公网域名，解析与连接绑定同一 IP 以阻断 DNS rebinding；不设人工审核兜底，因为那会把信任根从密码学证明降级为人工判断。
- **状态机与失败方向**：验证状态为 pending → verified（30 天）→ expired（7 天宽限）→ suspended。宽限期内已签发 token 仍有效，但 suspended 后不再签发该 audience。任何读取失败、挑战不匹配、域名不可信都 fail closed，返回 `active:false`、`invalid_target` 或验证失败，不回退到旧白名单。
- **端点边界**：RFC 7662 `/oauth2/introspect` 只回答 token 元数据，认证失败才是 401，无效 token 一律 200 `active:false`；集中策略判定独立为 `/oauth2/authorize-check`，与 gRPC Authorize 共用决策器。浏览器 SDK 删除 `introspect()`，资源端 secret 不再进入前端。
- **撤销语义不变**：所有授权仍受 ADR-0004 约束，判定路径逐次读取权威 `policy_version`。per-tenant 加载锁只提升并发度，不引入绕过版本检查的长期缓存。

代价是应用必须先提供公网 HTTPS 元数据端点才能拿到自定义 audience，纯内网应用只能用默认 `iam-userinfo`；这是为了消除 audience confusion 而接受的降级。权限点注册与 scope 交集也意味着应用多申请能力不会让主体凭空提权，只会让签发 scope 变小。
