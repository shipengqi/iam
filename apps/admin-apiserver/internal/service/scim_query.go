package service

import (
	"context"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
)

// SCIM 查询类型从仓储层透出，HTTP 查询 module 只依赖 service 层。
type SCIMFilter = repository.SCIMFilter
type SCIMListQuery = repository.SCIMListQuery

type SCIMUserPage struct {
	Records []SCIMUserRecord
	Total   int
}

type SCIMGroupPage struct {
	Records []SCIMGroupRecord
	Total   int
}

// QueryUsers 优先走仓储的 SQL 下推查询；仓储不支持或表达式无法下推时返回
// supported=false，由 SCIM 查询 module 回退到全量扫描路径。
func (p *SCIMProvisioner) QueryUsers(ctx context.Context, query repository.SCIMListQuery) (SCIMUserPage, bool, error) {
	queryer, ok := p.users.repo.(repository.SCIMUserQueryer)
	if !ok {
		return SCIMUserPage{}, false, nil
	}
	result, supported, err := queryer.QuerySCIMUsers(ctx, query)
	if err != nil || !supported {
		return SCIMUserPage{}, supported, err
	}
	records, err := p.hydrateUsers(ctx, result.Users)
	if err != nil {
		return SCIMUserPage{}, true, err
	}
	return SCIMUserPage{Records: records, Total: result.Total}, true, nil
}

// QueryGroups 优先走仓储的 SQL 下推查询，其余情况回退全量扫描。
func (p *SCIMProvisioner) QueryGroups(ctx context.Context, query repository.SCIMListQuery) (SCIMGroupPage, bool, error) {
	queryer, ok := p.groups.(repository.SCIMGroupQueryer)
	if !ok {
		return SCIMGroupPage{}, false, nil
	}
	result, supported, err := queryer.QuerySCIMGroups(ctx, query)
	if err != nil || !supported {
		return SCIMGroupPage{}, supported, err
	}
	records, err := p.hydrateGroups(ctx, result.Groups)
	if err != nil {
		return SCIMGroupPage{}, true, err
	}
	return SCIMGroupPage{Records: records, Total: result.Total}, true, nil
}

func (p *SCIMProvisioner) hydrateUsers(ctx context.Context, rows []domain.User) ([]SCIMUserRecord, error) {
	if len(rows) == 0 {
		return []SCIMUserRecord{}, nil
	}
	ids := make([]string, len(rows))
	for i := range rows {
		ids[i] = rows[i].ID
	}
	extsByUser, err := p.userExts.ListByUserIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	groupsByUser, err := p.groups.ListGroupsForMembers(ctx, ids)
	if err != nil {
		return nil, err
	}
	tenantID, _ := domain.TenantIDFromContext(ctx)
	out := make([]SCIMUserRecord, len(rows))
	for i := range rows {
		u := rows[i]
		var ext *domain.SCIMUserExt
		if found, ok := extsByUser[u.ID]; ok {
			cp := found
			ext = &cp
		} else {
			ext = &domain.SCIMUserExt{TenantID: tenantID, UserID: u.ID}
		}
		out[i] = SCIMUserRecord{User: u, Ext: ext, Groups: groupsByUser[u.ID]}
	}
	return out, nil
}

func (p *SCIMProvisioner) hydrateGroups(ctx context.Context, rows []domain.SCIMGroup) ([]SCIMGroupRecord, error) {
	if len(rows) == 0 {
		return []SCIMGroupRecord{}, nil
	}
	groupIDs := make([]string, len(rows))
	for i := range rows {
		groupIDs[i] = rows[i].ID
	}
	allMembers, err := p.groups.ListMembersForGroups(ctx, groupIDs)
	if err != nil {
		return nil, err
	}
	membersByGroup := make(map[string][]domain.SCIMGroupMember, len(rows))
	for _, m := range allMembers {
		membersByGroup[m.GroupID] = append(membersByGroup[m.GroupID], m)
	}
	displays, err := p.memberDisplays(ctx, allMembers)
	if err != nil {
		return nil, err
	}
	out := make([]SCIMGroupRecord, len(rows))
	for i := range rows {
		out[i] = SCIMGroupRecord{
			Group:    rows[i],
			Members:  membersByGroup[rows[i].ID],
			Displays: displays,
		}
	}
	return out, nil
}
