package repository

import (
	"context"
	"fmt"

	"github.com/iam-platform/iam/packages/go/domain"
)

// validateNoCycle 在写入 Group 成员前检查嵌套组图，拒绝形成环的写入。
// 只有新增的 Group 类型成员可能引入环；User 成员直接返回 nil。
// 图从仓储当前状态读取（生产路径经 uow 的事务句柄），再叠加本次待写入的边。
func validateNoCycle(ctx context.Context, groups SCIMGroupRepository, groupID string, added []domain.SCIMGroupMember) error {
	hasGroupMember := false
	for _, member := range added {
		if member.MemberType == "Group" {
			hasGroupMember = true
			break
		}
	}
	if !hasGroupMember {
		return nil
	}

	const batch = 200
	edges := map[string][]string{}
	for offset := 0; ; offset += batch {
		rows, err := groups.List(ctx, offset, batch)
		if err != nil {
			return err
		}
		for i := range rows {
			members, err := groups.ListMembers(ctx, rows[i].ID)
			if err != nil {
				return err
			}
			for _, member := range members {
				if member.MemberType == "Group" {
					edges[rows[i].ID] = append(edges[rows[i].ID], member.MemberID)
				}
			}
		}
		if len(rows) < batch {
			break
		}
	}
	for _, member := range added {
		if member.MemberType == "Group" {
			edges[groupID] = append(edges[groupID], member.MemberID)
		}
	}

	// 存量脏数据若已包含经过本组的环，也不能继续叠加写入。
	if groupReaches(edges, groupID, groupID) {
		return fmt.Errorf("scim: group membership cycle at %s", groupID)
	}
	for _, member := range added {
		if member.MemberType == "Group" && groupReaches(edges, member.MemberID, groupID) {
			return fmt.Errorf("scim: group membership cycle %s -> %s", groupID, member.MemberID)
		}
	}
	return nil
}

// groupReaches 判断从 from 出发、沿至少一条 Group 成员边能否到达 target。
// 必须从后继节点起步：from == target 本身不构成环，走回自身才算。
func groupReaches(edges map[string][]string, from, target string) bool {
	visited := map[string]bool{}
	stack := append([]string{}, edges[from]...)
	for len(stack) > 0 {
		current := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visited[current] {
			continue
		}
		visited[current] = true
		if current == target {
			return true
		}
		stack = append(stack, edges[current]...)
	}
	return false
}
