package grpcserver_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	authpb "github.com/iam-platform/iam/packages/go/proto"
)

// fixedErrSessions 让「句柄查询返回哪个错误」成为测试输入，
// 用来区分 ErrNoSession（正常业务结果）与其他存储故障。
type fixedErrSessions struct{ err error }

func (f fixedErrSessions) GetByHandle(context.Context, string, string) (*sso.Session, error) {
	return nil, f.err
}

// staleGeneration 模拟凭据代际已推进：会话记录还在，但代际不再有效。
type staleGeneration struct{ err error }

func (c staleGeneration) Check(context.Context, string, string, int64) error { return c.err }

// TestGetSessionReportsAbsentAndExpiredSessionsAsInactive 守护 AUTH-09：
// sso.Store 对「不存在 / 已过期」的会话返回 ErrNoSession，这是查询正常完成的结果，
// 必须映射为 Active=false + 空 error_code；映射成 STATE_UNAVAILABLE 会让资源端
// 把每一次普通登出都当成 Redis/DB 故障（重试、告警、拒绝刷新）。
//
// 这里用真实 sso.MemoryStore 而不是桩：桩返回 (nil, nil) 恰好绕过出错的
// `if err != nil` 分支，正是该缺陷此前没有被测试发现的原因。
func TestGetSessionReportsAbsentAndExpiredSessionsAsInactive(t *testing.T) {
	ctx := context.Background()
	store := sso.NewMemoryStore()

	// ttl 为负：会话落库即过期，等价于「登录超时后资源端仍持有旧 sid」。
	expired, err := store.Create(domain.WithCredentialVersion(ctx, 1), "t1", "u1", -time.Minute)
	if err != nil {
		t.Fatalf("Create expired session: %v", err)
	}

	for _, tc := range []struct {
		name      string
		sessionID string
	}{
		{"absent handle", "no-such-handle"},
		{"expired session", expired.Handle},
	} {
		t.Run(tc.name, func(t *testing.T) {
			states := &fakeStates{active: map[string]bool{"u1": true}}
			client := newClient(t, fakeVerifier{}, store, states, admittedStub(1))

			resp, err := client.GetSession(ctx, &authpb.GetSessionRequest{TenantId: "t1", SessionId: tc.sessionID})
			if err != nil {
				t.Fatalf("inactive session must be a response body, got status error %v", err)
			}
			if resp.GetActive() {
				t.Fatalf("inactive session reported Active=true: %+v", resp)
			}
			if resp.GetErrorCode() != "" {
				t.Fatalf("error_code = %q, want empty (not a state outage)", resp.GetErrorCode())
			}
			if resp.GetUserId() != "" {
				t.Fatalf("inactive session leaked user_id %q", resp.GetUserId())
			}
			// 会话本身无效时无需再查权威状态：少一次 DB 往返，也不给停用用户多一条路径。
			if states.calls() != 0 {
				t.Fatalf("inactive session touched authoritative state %d times", states.calls())
			}
		})
	}
}

// TestGetSessionReportsStaleCredentialGenerationAsInactive 守护 AUTH-09 的代际分支：
// versionedStore.GetByHandle 在凭据代际失效时返回 ErrNoSession，gRPC 面同样必须
// 报「会话无效」而不是基础设施故障——否则改密/全局下线后资源端会持续 503。
func TestGetSessionReportsStaleCredentialGenerationAsInactive(t *testing.T) {
	ctx := context.Background()
	base := sso.NewMemoryStore()
	sess, err := base.Create(domain.WithCredentialVersion(ctx, 1), "t1", "u1", time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	store := sso.NewVersionedStore(base, staleGeneration{err: credentialstate.ErrInvalid})

	states := &fakeStates{active: map[string]bool{"u1": true}}
	client := newClient(t, fakeVerifier{}, store, states, admittedStub(1))

	resp, err := client.GetSession(ctx, &authpb.GetSessionRequest{TenantId: "t1", SessionId: sess.Handle})
	if err != nil {
		t.Fatalf("stale generation must be a response body, got status error %v", err)
	}
	if resp.GetActive() || resp.GetErrorCode() != "" {
		t.Fatalf("stale generation response = %+v, want inactive with empty error_code", resp)
	}
}

// TestGetSessionSeparatesNoSessionFromStoreFailure 守住错误分流的边界：
// ErrNoSession（含被包装的情况）→ 空 error_code；其余错误 → STATE_UNAVAILABLE。
// 两者混用会让调用方无法决定「重新登录」还是「等待恢复」。
func TestGetSessionSeparatesNoSessionFromStoreFailure(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name     string
		err      error
		wantCode string
	}{
		{"bare ErrNoSession", sso.ErrNoSession, ""},
		{"wrapped ErrNoSession", fmt.Errorf("session handle lookup: %w", sso.ErrNoSession), ""},
		{"store down", errors.New("redis down"), grpcserver.CodeStateUnavailable},
		{"wrapped store down", fmt.Errorf("redis: %w", errors.New("connection reset")), grpcserver.CodeStateUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			states := &fakeStates{active: map[string]bool{"u1": true}}
			client := newClient(t, fakeVerifier{}, fixedErrSessions{err: tc.err}, states, admittedStub(1))

			resp, err := client.GetSession(ctx, &authpb.GetSessionRequest{TenantId: "t1", SessionId: "s1"})
			if err != nil {
				t.Fatalf("lookup failure must be a response body, got status error %v", err)
			}
			if resp.GetActive() {
				t.Fatalf("failed lookup reported Active=true: %+v", resp)
			}
			if resp.GetErrorCode() != tc.wantCode {
				t.Fatalf("error_code = %q, want %q", resp.GetErrorCode(), tc.wantCode)
			}
			if states.calls() != 0 {
				t.Fatalf("failed lookup touched authoritative state %d times", states.calls())
			}
		})
	}
}
