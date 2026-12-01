package authn

import "context"

type contextKey struct{}

// WithContext 把「已由受控链路确认」的认证事实放进 context。
//
// 唯一允许的写入点是签发边界（sessionissue）：它先校验上下文与主体一致，
// 再交给会话存储。读取方不得据此推断浏览器声明，也不得用当前用户状态补填。
func WithContext(ctx context.Context, c Context) context.Context {
	return context.WithValue(ctx, contextKey{}, c.Clone())
}

// FromContext 读取认证事实；ok=false 表示本次没有可信证据（例如旧装配或测试直建会话）。
func FromContext(ctx context.Context) (Context, bool) {
	c, ok := ctx.Value(contextKey{}).(Context)
	return c, ok
}
