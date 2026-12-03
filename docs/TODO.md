# 待实现清单

> 维护日期：2026-12-03
> 原则：只列**尚未落地**且**后续要做**的事项。已完成项移到 [ARCHITECTURE.md](ARCHITECTURE.md) 的实现记录或归档，不在这里堆积。
> 来源：代码现状（以代码为准）、[ARCHITECTURE.md](ARCHITECTURE.md) 中标注【远期】/「仍未实现」的条目、[design/account-recovery-design.md](design/account-recovery-design.md) §12 的实现偏差。
> 项目约定：开发阶段不兼容旧数据、不留兼容壳；遵循 deep module（小接口 + 深实现）。

---

## P1 — 下一轮优先

### 1. 账号恢复 P2（邮件体验与多租户）

来源：[design/account-recovery-design.md](design/account-recovery-design.md) §10/§12。P0+P1 已落地，以下为剩余项：

| 项 | 内容 | 验收口径 |
|---|---|---|
| 1.1 | 邮件模板化：`mail.RegisterTemplate` + i18n + 品牌色，去掉代码内硬编码中文 HTML | 中英文邮件正确渲染；新增 `Notification.Subject` 字段并让 `Delivery.Send` 优先取它（同步 worker / F2 收据测试） |
| 1.2 | 租户品牌域名链接：重置/验证链接走租户配置域名，不再依赖全局 `PAGES_BASE_URL` | 与 `console-web/src/login-page-url.ts` 的规则对齐：强制带 `tenant_id`、拒绝 `*.example.*` 占位值、不带 `api_base`/`issuer`；规则下沉为共享契约，不造第二套拼装 |
| 1.3 | 管理端账号恢复能力：重发验证邮件、标记邮箱已验证、展示验证状态 | 走既有 `console:admin` 权限；写操作有审计；权限点按实际路由判定补齐 |
| 1.4 | 找回验证码：按 `cfg.Auth.CaptchaMode` 在找回端点接验证码 | 不破坏防枚举：统一响应、统一耗时；验证码失败分支不得泄露账号存在性 |

**1.5 邮件可达性（运维前置）**：无 SPF/DKIM/DMARC、退信处理、发送配额监控时，验证邮件进垃圾箱会让「未验证邮箱不能登录」变成可用性事故。上线前至少提供 1.3 的管理员兜底端点。

### 2. OIDC 登录入口的邮箱验证拦截

来源：[design/account-recovery-design.md](design/account-recovery-design.md) §12 偏差 1。当前只有 `/api/v1/auth/login` 拦截 `RequireVerifiedEmail`，`oidc_handler.go` 的 `passwordLogin` 未注入 recovery。

- 验收：两个账密入口行为一致；联邦用户由 IdP 声明 `EmailVerifiedAt`，不受影响。

---

## P2 — 架构文档明确「仍未实现」

来源：[ARCHITECTURE.md](ARCHITECTURE.md) §11、§6.1、ADR-0008/0010。

| 项 | 内容 | 来源 |
|---|---|---|
| 2.1 | Go SDK 本地 JWKS JWT 校验中间件 + introspection | ARCHITECTURE §11「仍未实现」 |
| 2.2 | HTTP introspect 端点（P1-6）+ CORS（P2-6）+ 限流（P2-3），之后才能封装 JS/React SDK | ARCHITECTURE §11；[archive/2026-11-29/AUDIT-GAPS.md](archive/2026-11-29/AUDIT-GAPS.md) |
| 2.3 | RBAC `dom` 表示与逐元组权限缓存键 `iam:{tenant}:perm:{sub}:{dom}:{obj}:{act}` | ARCHITECTURE §6.1「尚未实现」 |
| 2.4 | 组织继承的成员有效性、业务数据范围、委派约束补齐；独立平台管理模型落地 | ARCHITECTURE §6.1、ADR-0002 |
| 2.5 | 联邦身份绑定的数据结构、事务与实际身份源验收 | ADR-0010 |
| 2.6 | `prompt=none` 静默认证、补充认证及受限流程的协议与前端衔接 | ADR-0008 |

---

## P3 — 【远期】（需先做产品决策）

来源：ARCHITECTURE §16.6～16.10，均已确认「尚未纳入基础链路」。

- 权限申请审批流、临时提权（带过期时间）、职责分离 SoD、委托代办、ABAC/ReBAC（§16.6）
- 合规报表导出、GDPR 数据导出与遗忘权流程（§16.7）
- 租户自助开通/降级、平台运营后台（§16.9）——tenant 创建当前属平台运营动作，不放进 console-web
- 异地多活、单元化、认证服务跨区部署（§16.10）
- 租户级配额：用户数/应用数/API QPS/邮件条数，超限告警与限流（§16.9）

---

## 明确不做（避免重新拾起）

- **短信找回/短信验证**：`sms.Sender` / `AliyunSender` / `notify.Delivery` sms 分支已具备，账号恢复侧固定 `Channel="email"`；用户 2026-12-03 确认暂不做。
- **多租户 loop 之外的租户自助开通**：见 ARCHITECTURE §16.9【远期】与项目长期约定。
- **旧接口兼容层**：开发阶段不兼容旧数据、不留 deprecated 包装。

---

## 维护提示

- 完成某项后：从本文件删除，把结论写进 `ARCHITECTURE.md` 的对应章节或新 ADR；若是轮次产物，用 `git mv` 移入 `archive/<日期>/`。
- 新增待办时写清楚**来源链接**与**验收口径**，不要只写「待完善」。
