// Package sdk 提供业务系统接入 IAM 的 Go 端能力：
//
//   - OIDC 客户端（Client）：Discovery / AuthCodeURL / Exchange / Refresh / Userinfo，
//     供业务 app 作为 OIDC Relying Party 跳通用登录页完成认证。
//   - 集中鉴权客户端（Authorizer）：经 gRPC 调 auth-service 的 Authorize /
//     ValidateToken，业务请求带 token + resource + action 即可完成认证鉴权。
//     身份由 auth-service 从 token 解析，本 SDK 不做本地 Enforce 或策略缓存。
//   - HTTP introspect 客户端（HTTPIntrospector）：与 gRPC 走同一服务端决策器，
//     供不便于保留 gRPC 连接的资源端使用。
//   - 资源端中间件（Require）：标准 net/http，取 Bearer token、委托 Decider、
//     fail-closed；允许时把 Decision 注入 request context。
//
// 当前能力边界：OIDC 客户端、gRPC/HTTP 鉴权客户端与 net/http 中间件已实现；
// 本地 JWKS 验签不在范围内——本地验签会造成策略快照分叉、权限收回延迟。
//
// 模块 9 实现；HTTP introspect 与中间件见候选能力「Go SDK 资源服务端 JWT 校验中间件」。
package sdk
