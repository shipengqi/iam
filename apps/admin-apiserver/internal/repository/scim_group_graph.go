package repository

import (
	"context"
	"fmt"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// validateNoCycle 在写入 Group 成员前检查嵌套组图，拒绝形成环的写入。
// 只有新增的 Group 类型成员可能引入环；User 成员直接返回 nil。
// 图从仓储当前状态读取（生产路径经 uow 的事务句柄），再叠加本次待写入的边。
func validateNoCycle(ctx context.Context, groups SCIMGroupRepository, groupID string, added []domain.SCIMGroupMember) error {
	if !hasGroupMember(added) {
		return nil
	}
	return validateGraphNoCycle(ctx, groups, groupID, added)
}

// validateGraphNoCycle 用单条 Group 边查询校验 groupID 是否位于环上。
// 调用方若已把删除/替换/新增写入事务，读到的边即最终状态，added 传 nil 即可；
// 尚未落库的写入（Create/Update 路径）则把新边叠加到当前图上。
func validateGraphNoCycle(ctx context.Context, groups SCIMGroupRepository, groupID string, added []domain.SCIMGroupMember) error {
	rows, err := groups.ListGroupEdges(ctx)
	if err != nil {
		return err
	}
	edges := make(map[string][]string, len(rows))
	for _, row := range rows {
		if row.MemberType == "Group" {
			edges[row.GroupID] = append(edges[row.GroupID], row.MemberID)
		}
	}
	for _, member := range added {
		if member.MemberType == "Group" {
			edges[groupID] = append(edges[groupID], member.MemberID)
		}
	}

	// 存量脏数据若已包含经过本组的环，也不能继续叠加写入。
	if groupReaches(edges, groupID, groupID) {
		return response.NewAPIError(response.CodeValidation, fmt.Sprintf("scim: group membership cycle at %s", groupID), nil)
	}
	for _, member := range added {
		if member.MemberType == "Group" && groupReaches(edges, member.MemberID, groupID) {
			return response.NewAPIError(response.CodeValidation, fmt.Sprintf("scim: group membership cycle %s -> %s", groupID, member.MemberID), nil)
		}
	}
	return nil
}

func hasGroupMember(members []domain.SCIMGroupMember) bool {
	for _, member := range members {
		if member.MemberType == "Group" {
			return true
		}
	}
	return false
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
