package grpcserver

import (
	"context"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"strings"
)

// GetUserLockouts 是批量读：一次取回全部用户，再一次批量读全部锁 key。
// 逐用户取用户 + 逐 key 读锁会让 200 个用户产生最多 200 次 SQL 与
// 800 次 Redis 往返，这是本 RPC 唯一的性能约束。
func (s *Server) GetUserLockouts(ctx context.Context, req *authpb.GetUserLockoutsRequest) (*authpb.GetUserLockoutsResponse, error) {
	tenantID := strings.TrimSpace(req.GetTenantId())
	if tenantID == "" || len(req.GetUserIds()) > 200 {
		return nil, status.Error(codes.InvalidArgument, "tenant and at most 200 users are required")
	}
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, "tenant context mismatch")
	}
	if _, err := s.admission.Admit(bound, tenantID); err != nil {
		return nil, status.Error(codes.Unavailable, "tenant admission unavailable")
	}
	keysByUser, allKeys, err := s.lockoutKeysByUser(bound, tenantID, req.GetUserIds())
	if err != nil {
		return nil, err
	}
	statuses, err := s.lockouts.CheckMany(bound, allKeys)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "lockout read failed")
	}
	states := make(map[string]*authpb.UserLockout, len(keysByUser))
	for id, keys := range keysByUser {
		state := &authpb.UserLockout{}
		for _, key := range keys {
			value := statuses[key]
			if value.Locked && value.LockedUntil != nil && value.LockedUntil.Unix() > state.LockedUntilUnix {
				state.LockedUntilUnix = value.LockedUntil.Unix()
			}
		}
		states[id] = state
	}
	return &authpb.GetUserLockoutsResponse{States: states}, nil
}

// lockoutKeysByUser 一次取回全部用户，把每个用户展开成锁 key。
// 返回按用户分组的 key 与去重后的全量 key（供一次批量读）。
// 用户缺失或租户不符一律 fail-closed，不返回「未锁定」。
func (s *Server) lockoutKeysByUser(ctx context.Context, tenantID string, ids []string) (map[string][]string, []string, error) {
	unique := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if id == "" {
			return nil, nil, status.Error(codes.InvalidArgument, "user id is required")
		}
		if _, done := seen[id]; done {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	users, err := s.lockoutUsers.GetByIDs(ctx, unique)
	if err != nil {
		return nil, nil, status.Error(codes.Unavailable, "lockout account unavailable")
	}
	grouped := make(map[string][]string, len(unique))
	all := make([]string, 0, len(unique)*4)
	for _, id := range unique {
		u := users[id]
		if u == nil || u.TenantID != tenantID {
			return nil, nil, status.Error(codes.Unavailable, "lockout account unavailable")
		}
		keys := lockoutKeys(tenantID, u)
		grouped[id] = keys
		all = append(all, keys...)
	}
	return grouped, all, nil
}

// lockoutKeys 是一个用户全部计数 key 的唯一展开规则：userID 归并锁 +
// 非空标识 key。读锁与解锁共用它，避免两条路径漏掉同一把锁。
func lockoutKeys(tenantID string, u *domain.User) []string {
	keys := []string{lockout.UserKey(tenantID, u.ID)}
	for _, identifier := range []string{u.Phone, u.Email, u.Username} {
		if identifier != "" {
			keys = append(keys, lockout.IdentifierKey(tenantID, identifier))
		}
	}
	return keys
}

// userLockoutKeys 是单用户路径（ClearLockout）的入口，与批量读共用展开规则。
func (s *Server) userLockoutKeys(ctx context.Context, tenantID, id string) ([]string, error) {
	users, err := s.lockoutUsers.GetByIDs(ctx, []string{id})
	if err != nil {
		return nil, status.Error(codes.Unavailable, "lockout account unavailable")
	}
	u := users[id]
	if u == nil || u.TenantID != tenantID {
		return nil, status.Error(codes.Unavailable, "lockout account unavailable")
	}
	return lockoutKeys(tenantID, u), nil
}
