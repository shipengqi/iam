# 集中式 introspect 可用性预算

> 状态：**设计预算，非实测验收**。本文把 ADR-0004「不做本地 JWKS 验签」带来的运行时权衡写清楚；实际 p99 / HA / 故障演练仍属 [TODO.md](../TODO.md) P1 的外部验收项。
> 适用端点：`POST /api/v1/introspect`。Go 资源端经 `packages/go/sdk` 的 `HTTPIntrospector` 与 `Require` 消费该端点；JS SDK 的 `introspect()` 使用同一语义。

## 1. 不变量

1. **决策权唯一在 auth-service**：SDK 不做本地策略计算、不缓存 allow、不本地验签。权限收回必须即时生效（ADR-0004）。
2. **三种结果严格分开**：
   - `allowed=true/false` 是正常决策结果（200）；
   - 401 是 token/调用方认证失败，带 `details.error_code`；
   - 503 / 传输失败 / 超时是「无法取得可信结论」。
3. **fail-closed**：决策不可得时资源端返回 503，绝不调用 `next`，绝不把 401/403 当成网络故障重试，也绝不把网络故障降级为 allow。
4. **调用方必须认证**：资源服务端使用 `client_secret_basic`（RFC 7662），凭证经 `WithResourceServerCredentials(tenantID, clientID, secret)` 注入；被检查的 token 只在请求体中传递。

## 2. 延迟预算

下表是生产目标，不是当前实测值。所有数值按单可用区正常路径给出；跨可用区调用另加网络预算。

| 阶段 | p99 目标 | p999 目标 | 说明 |
|---|---:|---:|---|
| SDK 本地准备（Bearer 提取、资源模板、JSON 编码） | 1 ms | 3 ms | `Require` 不做策略计算 |
| TCP + TLS 握手（命中连接池时不发生） | 20 ms | 100 ms | 生产必须提供带连接池的 `http.Client` |
| auth-service 端点决策（含限流、调用方认证、策略判定） | 50 ms | 200 ms | 不含排队；排队算作可用性失败 |
| 响应读取与反序列化 | 3 ms | 10 ms | 响应体上限 1 MiB |
| **端到端 p99（连接复用）** | **≤ 100 ms** | **≤ 500 ms** | 业务请求的总增量 |
| 客户端硬超时 | **2 s** | **2 s** | `HTTPIntrospector` 默认值；超时即 503 |

预算分解用于容量规划：`并发连接数 ≈ 峰值 RPS × p99 延迟（秒）`。例如 2,000 RPS × 0.05 s ≈ 100 个并发决策；按 60% 利用率规划，需要至少 167 个可用连接，再按副本数分摊。

## 3. 可用性预算

由于每个受保护请求都同步依赖 introspect，**受保护业务端点的可用性上限不超过 auth-service introspect 的可用性**。

| 指标 | 目标 |
|---|---:|
| auth-service introspect 月度可用性 | ≥ 99.95% |
| 单业务受保护端点可用性上限 | = auth 可用性 × 业务自身可用性；auth 99.95% 时上限为 99.95% |
| 允许的可用性失败 | 传输错误、5xx、客户端超时、限流 429；401/403 不计入 |
| 故障下行为 | `Require` 立即返回 503；业务侧可选择 bulkhead / 熔断，但不能放行 |

`RATE_LIMIT_TOKEN` 默认值为 60；它是 auth-service 的保护阀，不是资源端的重试额度。资源端重试必须有界，否则一次 auth 抖动会被放大成限流雪崩。

## 4. 连接池与超时配置

`NewHTTPIntrospector(baseURL, nil, opts...)` 的回退是 `&http.Client{Timeout: 2s}`：保证有硬超时，但**没有生产级连接池**。生产装配必须显式提供 transport：

```go
transport := &http.Transport{
    Proxy:                 http.ProxyFromEnvironment,
    MaxIdleConns:          200,
    MaxIdleConnsPerHost:   100,
    MaxConnsPerHost:       200,
    IdleConnTimeout:       90 * time.Second,
    TLSHandshakeTimeout:   500 * time.Millisecond,
    ResponseHeaderTimeout: 800 * time.Millisecond,
    ExpectContinueTimeout: 0,
    ForceAttemptHTTP2:     true,
    // TLSClientConfig 配置内部 CA / mTLS 客户端证书；禁止 InsecureSkipVerify。
}
client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
introspector, err := sdk.NewHTTPIntrospector(authBaseURL, client,
    sdk.WithResourceServerCredentials(tenantID, clientID, secret))
```

约束：

- `Timeout` 必须存在且不大于 2 s；它覆盖连接、TLS、请求、响应体读取全过程。
- `Context` 取消必须沿入站请求传递；`Decide` 用 `http.NewRequestWithContext`，不要改用 `http.Post`。
- `MaxConnsPerHost` 按上节公式随峰值 RPS 调整；过小会排队并放大 p99，过大会在 auth 故障时制造快照风暴。
- 证书轮换走 transport 的 `TLSClientConfig`，不关闭校验。调用方凭证走 Basic Auth，不写入 URL 或日志。

## 5. 重试与熔断

- SDK 当前**不自动重试**。这一行为保持不变：决策是 POST，重复请求虽幂等，但无界重试会击穿限流。
- 资源端如需重试，只允许在整体 2 s 截止时间内对「传输错误或 503」重试 **最多 1 次**，使用 20–50 ms 抖动；不得重试 401、403、`VALIDATION_ERROR` 或业务 4xx。
- token 过期造成的 401 应先走 Normal OAuth 刷新，再重新发起业务请求，不能把 401 当 auth 不可用。
- 熔断器的唯一作用是快速失败：打开后直接返回 503，不允许本地放行。熔断恢复前先发一次低 QPS 探针。

## 6. HA 拓扑

**当前状态：多副本 HA 仍在 TODO P1，未做外部验收。** 以下是投产前必须满足的部署约束：

1. auth-service 至少 3 副本，跨至少 2 可用区；无状态 HTTP，不要求会话粘滞。
2. 共享 PostgreSQL、Redis、MQ 也要按 HA 部署。Redis 参与限流、撤销与 DPoP replay；Redis 不可用会让 introspect 503，不能视为可降级依赖。
3. 负载均衡器使用最小连接/least-request 策略；健康检查使用 gRPC `health.Check`，或由合成 introspect 请求提供 HTTP 探针。当前代码只有 gRPC 健康检查，HTTP 合成探针尚未实现。
4. 每个副本启动时会预热策略快照并订阅 policy hint；就绪前应完成预热，避免把请求打到空快照副本。
5. 滚动发布设置 `maxUnavailable=0` 与 PodDisruptionBudget；至少保留一个已完成预热的副本在线。
6. 容量按第 2 节公式计算，并保留一个副本作为 N+1 故障余量。

## 7. 验收清单（待外部执行）

- 正常负载压测：记录 introspect p50/p99/p999、错误率与连接池复用率，验证端到端 p99 ≤ 100 ms。
- 故障演练：逐个杀死 auth 副本、断开 Redis、注入延迟，确认资源端只返回 503，且没有一次请求被放行。
- 超时演练：注入 2 s 以上延迟，确认客户端超时后 `Require` 返回 503 且入站 context 被取消。
- 重试放大：在 auth 限流边界注入 503，确认资源端总重试不超过 1 次。
- 证书与凭证轮换：CA / mTLS / client secret 轮换期间不出现 fail-open，也不因缓存旧决策而放行已撤销权限。
- HA 验收：跨可用区关闭一个 auth 副本后，受保护端点可用性仍满足第 3 节预算。

## 8. 相关代码与文档

- `packages/go/sdk/introspect.go`：`HTTPIntrospector`、`WithResourceServerCredentials`、默认 2 s 超时。
- `packages/go/sdk/middleware.go`：`Require` 的 401/403/503 fail-closed 语义。
- `apps/auth-service/internal/handler/introspect_handler.go`：`POST /api/v1/introspect` 与调用方认证。
- `docs/reviews/2026-12-05/design-review.md` §4「集中式 introspect 的可用性代价」。
- `docs/ARCHITECTURE.md` §15.11：Go SDK 资源端鉴权客户端与中间件。
