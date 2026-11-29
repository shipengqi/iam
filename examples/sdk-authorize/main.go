// Command sdk-authorize 是最小示例：展示业务 app 如何用 IAM Go SDK 把请求
// 交给 auth-service 做集中认证鉴权（ARCHITECTURE §3「所有 app 走 auth-service」）。
//
// 运行前提：auth-service 已在 AUTH_GRPC_ADDR 监听，且已有可登录用户。
//   AUTH_GRPC_ADDR=localhost:18090 \
//   IAM_TOKEN='<OIDC access token>' \
//   go run .
//
// 输出 allowed / 身份 / 角色；鉴权决策完全由 auth-service 做出，
// 本示例不做本地 Enforce、不缓存策略。
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/iam-platform/iam/packages/go/sdk"
)

func main() {
	addr := os.Getenv("AUTH_GRPC_ADDR")
	if addr == "" {
		addr = "localhost:18090"
	}
	token := os.Getenv("IAM_TOKEN")
	if token == "" {
		log.Fatal("IAM_TOKEN is required: obtain an access token via the hosted login page first")
	}
	resource := os.Getenv("IAM_RESOURCE")
	if resource == "" {
		resource = "/api/v1/orders/:id"
	}
	action := os.Getenv("IAM_ACTION")
	if action == "" {
		action = "get"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	authorizer, err := sdk.NewAuthorizer(ctx, sdk.AuthorizerConfig{
		Addr: addr,
		// 生产配置 TLS：CACertFile / CertFile / KeyFile / ServerName。
	})
	if err != nil {
		log.Fatalf("new authorizer: %v", err)
	}
	defer authorizer.Close()

	decision, err := authorizer.Authorize(ctx, token, resource, action,
		sdk.WithAttrs(map[string]string{"request.path": "/api/v1/orders/42"}))
	if err != nil {
		log.Fatalf("authorize: %v", err)
	}
	if decision.ErrorCode != "" {
		fmt.Printf("认证/系统失败: code=%s（调用方应返回 401 或 503）\n", decision.ErrorCode)
		return
	}
	if !decision.Allowed {
		fmt.Printf("策略拒绝: user=%s 无 %s %s 权限（调用方应返回 403）\n",
			decision.UserID, action, resource)
		return
	}
	fmt.Printf("放行: user=%s tenant=%s roles=%v policy_version=%d\n",
		decision.UserID, decision.TenantID, decision.Roles, decision.PolicyVersion)
}
