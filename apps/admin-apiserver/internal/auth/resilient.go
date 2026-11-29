package auth

import (
	"context"
	"os"
	"strconv"
	"sync"
	"time"

	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	breakerClosed = iota
	breakerOpen
	breakerHalfOpen
)

// ResilienceConfig 控制 gRPC 调用的重试与熔断。默认只重试 1 次传输类错误，
// 避免与中间件的 2s 超时叠加放大延迟；业务拒绝（valid=false）从不重试。
type ResilienceConfig struct {
	MaxAttempts      int
	Backoff          time.Duration
	FailureThreshold int
	Cooldown         time.Duration
}

func DefaultResilienceConfig() ResilienceConfig {
	return ResilienceConfig{MaxAttempts: 2, Backoff: 50 * time.Millisecond, FailureThreshold: 5, Cooldown: 5 * time.Second}
}

// EnvInt 读取正整数环境变量，非法或缺失时使用默认值（供启动装配复用）。
func EnvInt(key string, fallback int) int { return envInt(key, fallback) }

func envInt(key string, fallback int) int {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func ResilienceConfigFromEnv() ResilienceConfig {
	cfg := DefaultResilienceConfig()
	cfg.MaxAttempts = envInt("AUTH_GRPC_RETRY_MAX", cfg.MaxAttempts)
	cfg.FailureThreshold = envInt("AUTH_GRPC_CIRCUIT_FAILURE_THRESHOLD", cfg.FailureThreshold)
	if v := envInt("AUTH_GRPC_RETRY_BACKOFF_MS", int(cfg.Backoff/time.Millisecond)); v > 0 {
		cfg.Backoff = time.Duration(v) * time.Millisecond
	}
	if v := envInt("AUTH_GRPC_CIRCUIT_COOLDOWN_MS", int(cfg.Cooldown/time.Millisecond)); v > 0 {
		cfg.Cooldown = time.Duration(v) * time.Millisecond
	}
	return cfg
}

// ResilientClient 包装 authpb.AuthServiceClient，增加重试与三态熔断。
// 它保持原客户端接口签名，中间件与撤销适配器无需改动。
type ResilientClient struct {
	inner authpb.AuthServiceClient
	cfg   ResilienceConfig

	mu       sync.Mutex
	state    int
	failures int
	openedAt time.Time

	// 测试注入点
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

func NewResilientClient(inner authpb.AuthServiceClient, cfg ResilienceConfig) *ResilientClient {
	if cfg.MaxAttempts < 1 {
		cfg.MaxAttempts = 1
	}
	if cfg.FailureThreshold < 1 {
		cfg.FailureThreshold = 1
	}
	c := &ResilientClient{inner: inner, cfg: cfg}
	c.now = time.Now
	c.sleep = func(ctx context.Context, d time.Duration) error {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	return c
}

func (c *ResilientClient) currentTime() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *ResilientClient) before() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.currentTime()
	switch c.state {
	case breakerOpen:
		if now.Before(c.openedAt.Add(c.cfg.Cooldown)) {
			return status.Error(codes.Unavailable, "auth-service circuit breaker open")
		}
		c.state = breakerHalfOpen // 冷却结束，放行一次探测
		return nil
	case breakerHalfOpen:
		return status.Error(codes.Unavailable, "auth-service circuit breaker probing")
	default:
		return nil
	}
}

func (c *ResilientClient) onSuccess() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state = breakerClosed
	c.failures = 0
}

func (c *ResilientClient) onFailure() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == breakerHalfOpen {
		c.state = breakerOpen
		c.openedAt = c.currentTime()
		return
	}
	c.failures++
	if c.failures >= c.cfg.FailureThreshold {
		c.state = breakerOpen
		c.openedAt = c.currentTime()
	}
}

func retryable(err error) bool {
	if err == nil {
		return false
	}
	code := status.Code(err)
	return code == codes.Unavailable || code == codes.ResourceExhausted
}

func (c *ResilientClient) invoke(ctx context.Context, rpc func() error) error {
	if err := c.before(); err != nil {
		return err
	}
	for attempt := 1; ; attempt++ {
		err := rpc()
		if err == nil {
			c.onSuccess()
			return nil
		}
		if !retryable(err) || attempt >= c.cfg.MaxAttempts {
			if retryable(err) {
				c.onFailure()
			}
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		delay := c.cfg.Backoff * time.Duration(1<<(attempt-1))
		if err := c.sleep(ctx, delay); err != nil {
			return err
		}
	}
}

func (c *ResilientClient) ValidateToken(ctx context.Context, in *authpb.ValidateTokenRequest, opts ...grpc.CallOption) (*authpb.ValidateTokenResponse, error) {
	var resp *authpb.ValidateTokenResponse
	err := c.invoke(ctx, func() error {
		var err error
		resp, err = c.inner.ValidateToken(ctx, in, opts...)
		return err
	})
	return resp, err
}

func (c *ResilientClient) GetSession(ctx context.Context, in *authpb.GetSessionRequest, opts ...grpc.CallOption) (*authpb.GetSessionResponse, error) {
	var resp *authpb.GetSessionResponse
	err := c.invoke(ctx, func() error {
		var err error
		resp, err = c.inner.GetSession(ctx, in, opts...)
		return err
	})
	return resp, err
}

func (c *ResilientClient) CheckUsers(ctx context.Context, in *authpb.CheckUsersRequest, opts ...grpc.CallOption) (*authpb.CheckUsersResponse, error) {
	var resp *authpb.CheckUsersResponse
	err := c.invoke(ctx, func() error {
		var err error
		resp, err = c.inner.CheckUsers(ctx, in, opts...)
		return err
	})
	return resp, err
}

func (c *ResilientClient) RevokeUserTokens(ctx context.Context, in *authpb.RevokeUserTokensRequest, opts ...grpc.CallOption) (*authpb.RevokeUserTokensResponse, error) {
	var resp *authpb.RevokeUserTokensResponse
	err := c.invoke(ctx, func() error {
		var err error
		resp, err = c.inner.RevokeUserTokens(ctx, in, opts...)
		return err
	})
	return resp, err
}

// ClearLockout 是幂等的，沿用统一的重试/熔断口径：传输类错误可重试，
// 准入类 PermissionDenied 不重试。
func (c *ResilientClient) ClearLockout(ctx context.Context, in *authpb.ClearLockoutRequest, opts ...grpc.CallOption) (*authpb.ClearLockoutResponse, error) {
	var resp *authpb.ClearLockoutResponse
	err := c.invoke(ctx, func() error {
		var err error
		resp, err = c.inner.ClearLockout(ctx, in, opts...)
		return err
	})
	return resp, err
}

// Authorize 沿用统一重试/熔断：鉴权在热路径上，熔断后直接 fail-closed，
// 由 GRPCAuthorizer 把错误转成拒绝（不放行）。
func (c *ResilientClient) Authorize(ctx context.Context, in *authpb.AuthorizeRequest, opts ...grpc.CallOption) (*authpb.AuthorizeResponse, error) {
	var resp *authpb.AuthorizeResponse
	err := c.invoke(ctx, func() error {
		var err error
		resp, err = c.inner.Authorize(ctx, in, opts...)
		return err
	})
	return resp, err
}

var (
	_ authpb.AuthServiceClient = (*ResilientClient)(nil)
	_ TokenRevokerClient       = (*ResilientClient)(nil)
	_ AuthorizeClient          = (*ResilientClient)(nil)
)
