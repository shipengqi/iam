// Package groupgrant 把 SCIM 组角色绑定展开成 rbac 可消费的 user subject 绑定。
//
// 它是授权快照的深模块：调用方只看到「输入组图 + 组绑定，输出标准绑定」。
// 环、深度、租户隔离、活跃用户过滤与去重全部在此收口，rbac.Enforcer 与
// membership.EffectiveBindings 不需要知道组的存在。
package groupgrant

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/iam-platform/iam/packages/go/rbac"
)

const maxGroupDepth = 10

// ErrDepthExceeded 表示组嵌套超过上限。快照加载必须整体失败（fail-closed），
// 不允许静默截断成部分权限。
var ErrDepthExceeded = errors.New("groupgrant: group nesting depth exceeded")

// Binding 是一条当前有效的组角色绑定。RoleCode 由存储层在读取时解析，
// 展开器只处理已确定的角色名。
type Binding struct {
	TenantID  string
	GroupID   string
	RoleCode  string
	ExpiresAt *time.Time
}

// Member 是组成员边。MemberType 为 "User" 或 "Group"（与 SCIM 一致）。
type Member struct {
	TenantID   string
	GroupID    string
	MemberID   string
	MemberType string
}

// Graph 是某一租户的组成员关系与活跃用户集合；字段私有，只能由 NewGraph 构造。
type Graph struct {
	edges       map[string][]Member
	activeUsers map[string]bool
}

// NewGraph 把存储层读到的扁平行整理成可遍历图。
func NewGraph(members []Member, activeUserIDs []string) Graph {
	edges := make(map[string][]Member, len(members))
	for _, m := range members {
		edges[m.GroupID] = append(edges[m.GroupID], m)
	}
	for groupID := range edges {
		sort.SliceStable(edges[groupID], func(i, j int) bool {
			if edges[groupID][i].MemberType != edges[groupID][j].MemberType {
				return edges[groupID][i].MemberType < edges[groupID][j].MemberType
			}
			return edges[groupID][i].MemberID < edges[groupID][j].MemberID
		})
	}
	active := make(map[string]bool, len(activeUserIDs))
	for _, id := range activeUserIDs {
		active[id] = true
	}
	return Graph{edges: edges, activeUsers: active}
}

// Expander 是纯展开逻辑。零值可用；Now 可注入以固定过期判定时间。
type Expander struct {
	Now func() time.Time
}

type grantKey struct {
	subject   string
	role      string
	orgID     string
	inherit   bool
	expiresAt string
}

// Expand 把组绑定展开为 user subject 绑定。组绑定恒为 tenant 级：OrgID 为空、
// Inherit 为 false。跨租户输入、过期绑定、停用/删除用户均不产出。
// subject 非空时只展开该用户，供按请求主体收窄查询后的授权视图。
func (e Expander) Expand(_ context.Context, tenantID string, graph Graph, bindings []Binding, subject string) ([]rbac.RoleBinding, error) {
	now := time.Now().UTC()
	if e.Now != nil {
		now = e.Now().UTC()
	}
	seen := map[grantKey]bool{}
	out := make([]rbac.RoleBinding, 0)
	for _, binding := range bindings {
		if binding.TenantID != tenantID || binding.GroupID == "" || binding.RoleCode == "" {
			continue
		}
		if binding.ExpiresAt != nil && !binding.ExpiresAt.After(now) {
			continue
		}
		visited := map[string]bool{binding.GroupID: true}
		queue := []struct {
			id    string
			depth int
		}{{binding.GroupID, 0}}
		for len(queue) > 0 {
			current := queue[0]
			queue = queue[1:]
			for _, member := range graph.edges[current.id] {
				if member.TenantID != tenantID {
					continue
				}
				switch member.MemberType {
				case "User":
					if subject != "" && member.MemberID != subject {
						continue
					}
					if !graph.activeUsers[member.MemberID] {
						continue
					}
					key := grantKey{subject: member.MemberID, role: binding.RoleCode, expiresAt: expiryKey(binding.ExpiresAt)}
					if seen[key] {
						continue
					}
					seen[key] = true
					out = append(out, rbac.RoleBinding{
						TenantID: tenantID, Subject: member.MemberID, Role: binding.RoleCode,
						ExpiresAt: binding.ExpiresAt,
					})
				case "Group":
					if member.MemberID == "" || visited[member.MemberID] {
						continue // 直接环与间接环都在这里被阻断
					}
					if current.depth+1 >= maxGroupDepth {
						return nil, ErrDepthExceeded
					}
					visited[member.MemberID] = true
					queue = append(queue, struct {
						id    string
						depth int
					}{member.MemberID, current.depth + 1})
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Subject != out[j].Subject {
			return out[i].Subject < out[j].Subject
		}
		return out[i].Role < out[j].Role
	})
	return out, nil
}

func expiryKey(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
