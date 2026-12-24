package scim

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
)

func (r *Router) groupResource(ctx context.Context, group *domain.SCIMGroup, members []domain.SCIMGroupMember, displays map[string]string) scimGroup {
	resource := scimGroup{
		Schemas: []string{groupSchema}, ID: group.ID, DisplayName: group.DisplayName,
		Meta: newMeta("Group", group.ID, group.CreatedAt, group.UpdatedAt, group.Version),
	}
	if group.ExternalID != nil {
		resource.ExternalID = *group.ExternalID
	}
	resource.Members = make([]memberItem, 0, len(members))
	for _, m := range members {
		item := memberItem{Value: m.MemberID, Type: m.MemberType, Display: displays[m.MemberID]}
		if m.MemberType == "Group" {
			item.Ref = "/scim/v2/Groups/" + m.MemberID
		} else {
			item.Ref = "/scim/v2/Users/" + m.MemberID
		}
		resource.Members = append(resource.Members, item)
	}
	return resource
}

// memberDisplays 按成员类型批量解析展示名，避免列表接口 N 次 GetByID。
func (r *Router) memberDisplays(ctx context.Context, members []domain.SCIMGroupMember) map[string]string {
	out := make(map[string]string, len(members))
	groupIDs := make([]string, 0)
	userIDs := make([]string, 0)
	for _, m := range members {
		if m.MemberType == "Group" {
			groupIDs = append(groupIDs, m.MemberID)
		} else {
			userIDs = append(userIDs, m.MemberID)
		}
	}
	if len(groupIDs) > 0 {
		if q := r.groups.ListByIDs(ctx, groupIDs); q != nil {
			var groups []*domain.SCIMGroup
			if err := q.Find(&groups).Error; err == nil {
				for _, group := range groups {
					out[group.ID] = group.DisplayName
				}
			}
		}
	}
	if len(userIDs) > 0 {
		users, err := r.userRepo.ListByIDs(ctx, userIDs)
		if err == nil {
			for i := range users {
				out[users[i].ID] = users[i].DisplayName
			}
		}
	}
	return out
}

// normalizeMembers 校验成员引用并把 $ref/type 归一化为仓储所需的 (memberID, memberType)。
func (r *Router) normalizeMembers(c *gin.Context, groupID string, raw []memberItem) ([]domain.SCIMGroupMember, bool) {
	out := make([]domain.SCIMGroupMember, 0, len(raw))
	for _, item := range raw {
		value := strings.TrimSpace(item.Value)
		if value == "" && item.Ref != "" {
			parts := strings.Split(strings.TrimRight(item.Ref, "/"), "/")
			value = parts[len(parts)-1]
		}
		memberType := item.Type
		if memberType == "" {
			if strings.Contains(item.Ref, "/Groups/") {
				memberType = "Group"
			} else {
				memberType = "User"
			}
		}
		switch memberType {
		case "User", "Group":
		default:
			scimError(c, http.StatusBadRequest, "invalidValue", "member type must be User or Group")
			return nil, false
		}
		if value == "" {
			scimError(c, http.StatusBadRequest, "invalidValue", "member value is required")
			return nil, false
		}
		if value == groupID {
			scimError(c, http.StatusBadRequest, "invalidValue", "group cannot be its own member")
			return nil, false
		}
		if memberType == "User" {
			if _, err := r.userRepo.GetByID(c.Request.Context(), value); err != nil {
				apiError(c, err)
				return nil, false
			}
		} else if _, err := r.groups.GetByID(c.Request.Context(), value); err != nil {
			apiError(c, err)
			return nil, false
		}
		out = append(out, domain.SCIMGroupMember{
			TenantID: r.tenantFromRequest(c), GroupID: groupID, MemberID: value, MemberType: memberType,
		})
	}
	return out, true
}

// tenantFromRequest 从已鉴权上下文取租户 ID，写入成员行用于租户隔离。
func (r *Router) tenantFromRequest(c *gin.Context) string {
	tenantID, _ := domain.TenantIDFromContext(c.Request.Context())
	return tenantID
}

// groupSource 是组集合的查询 adapter：分批读到全集耗尽，再逐行加载成员。
// 扫描与 N+1 都留在这里，查询语义留在 module 内。
type groupSource struct{ router *Router }

func (s *groupSource) All(ctx context.Context) ([]any, error) {
	out := make([]any, 0)
	for offset := 0; ; offset += scanBatch {
		rows, err := s.router.groups.List(ctx, offset, scanBatch)
		if err != nil {
			return nil, err
		}
		groupIDs := make([]string, 0, len(rows))
		for i := range rows {
			groupIDs = append(groupIDs, rows[i].ID)
		}
		allMembers, err := s.router.groups.ListMembersForGroups(ctx, groupIDs)
		if err != nil {
			return nil, err
		}
		membersByGroup := make(map[string][]domain.SCIMGroupMember, len(rows))
		all := make([]domain.SCIMGroupMember, 0, len(allMembers))
		for _, m := range allMembers {
			membersByGroup[m.GroupID] = append(membersByGroup[m.GroupID], m)
			all = append(all, m)
		}
		displays := s.router.memberDisplays(ctx, all)
		for i := range rows {
			group := &rows[i]
			out = append(out, s.router.groupResource(ctx, group, membersByGroup[group.ID], displays))
		}
		if len(rows) < scanBatch {
			break
		}
	}
	return out, nil
}

func (r *Router) listGroups(c *gin.Context) {
	criteria, err := criteriaFromRequest(c)
	if err != nil {
		scimError(c, http.StatusBadRequest, "invalidValue", "invalid pagination")
		return
	}
	page, err := r.groupLister.List(c.Request.Context(), criteria)
	if err != nil {
		var invalid *InvalidCriteria
		if errors.As(err, &invalid) {
			scimError(c, http.StatusBadRequest, invalid.ScimType, invalid.Message)
			return
		}
		apiError(c, err)
		return
	}
	writeList(c, page.Resources, page.TotalResults, page.StartIndex, page.ItemsPerPage)
}

func (r *Router) createGroup(c *gin.Context) {
	var in scimGroup
	if !decode(c, &in) {
		return
	}
	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" {
		scimError(c, http.StatusBadRequest, "invalidValue", "displayName is required")
		return
	}
	externalID := externalPtr(in.ExternalID)
	if externalID != nil {
		if _, err := r.groups.GetByExternalID(c.Request.Context(), *externalID); err == nil {
			scimError(c, http.StatusConflict, "uniqueness", "externalId already exists")
			return
		} else if !errors.Is(err, repository.ErrNotFound) {
			apiError(c, err)
			return
		}
	}
	group := &domain.SCIMGroup{
		ID: service.NewID("g"), TenantID: r.tenantFromRequest(c),
		ExternalID: externalID, DisplayName: displayName, Version: 1,
	}
	members, ok := r.normalizeMembers(c, group.ID, in.Members)
	if !ok {
		return
	}
	if err := r.groups.CreateWithMembers(c.Request.Context(), group, members); err != nil {
		apiError(c, err)
		return
	}
	c.Header("Location", "/scim/v2/Groups/"+group.ID)
	writeResource(c, http.StatusCreated, r.groupResource(c.Request.Context(), group, members, r.memberDisplays(c.Request.Context(), members)), group.Version)
}

func (r *Router) getGroup(c *gin.Context) {
	group, err := r.groups.GetByID(c.Request.Context(), c.Param("id"))
	if err != nil {
		apiError(c, err)
		return
	}
	members, err := r.groups.ListMembers(c.Request.Context(), group.ID)
	if err != nil {
		apiError(c, err)
		return
	}
	if checkIfNoneMatch(c, group.Version) {
		notModified(c, group.Version)
		return
	}
	resource := r.groupResource(c.Request.Context(), group, members, r.memberDisplays(c.Request.Context(), members))
	writeResource(c, http.StatusOK, projectSingleResource(c, resource), group.Version)
}

func (r *Router) putGroup(c *gin.Context) {
	id := c.Param("id")
	group, err := r.groups.GetByID(c.Request.Context(), id)
	if err != nil {
		apiError(c, err)
		return
	}
	if !checkIfMatch(c, group.Version) {
		return
	}
	var in scimGroup
	if !decode(c, &in) {
		return
	}
	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" {
		scimError(c, http.StatusBadRequest, "invalidValue", "displayName is required")
		return
	}
	externalID := externalPtr(in.ExternalID)
	if externalID != nil {
		if other, err := r.groups.GetByExternalID(c.Request.Context(), *externalID); err == nil && other.ID != id {
			scimError(c, http.StatusConflict, "uniqueness", "externalId already exists")
			return
		} else if err != nil && !errors.Is(err, repository.ErrNotFound) {
			apiError(c, err)
			return
		}
	}
	members, ok := r.normalizeMembers(c, id, in.Members)
	if !ok {
		return
	}
	group.DisplayName = displayName
	group.ExternalID = externalID
	if err := r.groups.UpdateWithMembers(c.Request.Context(), group, members); err != nil {
		apiError(c, err)
		return
	}
	r.writeGroupResource(c, group)
}

func (r *Router) patchGroup(c *gin.Context) {
	id := c.Param("id")
	group, err := r.groups.GetByID(c.Request.Context(), id)
	if err != nil {
		apiError(c, err)
		return
	}
	if !checkIfMatch(c, group.Version) {
		return
	}
	var in patchRequest
	if !decode(c, &in) {
		return
	}
	// 一次 PATCH 的所有成员操作合并为一批，在单个 uow 内提交。
	// RFC 7644 §3.5.2：支持无 path 的对象值操作，将其展开为逐属性操作。
	ops := make([]patchOperation, 0, len(in.Operations))
	for _, op := range in.Operations {
		if !validPatchOp(op.Op) {
			scimError(c, http.StatusBadRequest, "invalidValue", "unsupported patch op: "+op.Op)
			return
		}
		if strings.TrimSpace(op.Path) == "" {
			fields, ok := op.Value.(map[string]any)
			if !ok {
				scimError(c, http.StatusBadRequest, "invalidSyntax", "path-less patch requires an object value")
				return
			}
			for key, value := range fields {
				ops = append(ops, patchOperation{Op: op.Op, Path: key, Value: value})
			}
			continue
		}
		ops = append(ops, op)
	}
	changes := make([]domain.MemberChange, 0, len(ops))
	for _, op := range ops {
		rawPath := strings.TrimSpace(op.Path)
		path := strings.ToLower(rawPath)
		remove := strings.EqualFold(op.Op, "remove")
		switch {
		case path == "displayname":
			if remove {
				scimError(c, http.StatusBadRequest, "invalidValue", "displayName cannot be removed")
				return
			}
			text, ok := op.Value.(string)
			if !ok || strings.TrimSpace(text) == "" {
				scimError(c, http.StatusBadRequest, "invalidValue", "displayName must be a non-empty string")
				return
			}
			group.DisplayName = strings.TrimSpace(text)
		case path == "externalid":
			if remove {
				group.ExternalID = nil
			} else {
				externalID := externalPtr(extractValue(op.Value, "value"))
				if externalID == nil {
					if text, ok := op.Value.(string); ok {
						externalID = externalPtr(text)
					}
				}
				if externalID != nil {
					if other, err := r.groups.GetByExternalID(c.Request.Context(), *externalID); err == nil && other.ID != id {
						scimError(c, http.StatusConflict, "uniqueness", "externalId already exists")
						return
					} else if err != nil && !errors.Is(err, repository.ErrNotFound) {
						apiError(c, err)
						return
					}
				}
				group.ExternalID = externalID
			}
		case path == "members" || path == "members.value" || strings.HasPrefix(path, "members["):
			targetID := ""
			if strings.HasPrefix(path, "members[") {
				// 过滤值必须从原始大小写的 path 提取，不能先整体小写（ADMIN-15）。
				targetID = filterValueInBrackets(rawPath)
				if targetID == "" {
					scimError(c, http.StatusBadRequest, "invalidPath", "member filter requires value eq")
					return
				}
			}
			if targetID != "" && remove {
				// 按 value 过滤的 remove 不需要 value 字段，也不能跨组删除。
				changes = append(changes, domain.MemberChange{Kind: domain.MemberChangeRemove, TargetID: targetID})
				continue
			}
			// RFC 7644 §3.5.2.2：{"op":"remove","path":"members"}（无 value）清空该组全部成员。
			if remove && targetID == "" && op.Value == nil {
				changes = append(changes, domain.MemberChange{Kind: domain.MemberChangeReplace, Members: nil})
				continue
			}
			raw, ok := parseMemberItems(op.Value)
			if !ok {
				scimError(c, http.StatusBadRequest, "invalidValue", "invalid member value")
				return
			}
			normalized, ok := r.normalizeMembers(c, id, raw)
			if !ok {
				return
			}
			switch {
			case targetID != "":
				changes = append(changes,
					domain.MemberChange{Kind: domain.MemberChangeRemove, TargetID: targetID},
					domain.MemberChange{Kind: domain.MemberChangeAdd, Members: normalized})
			case remove:
				for _, m := range normalized {
					changes = append(changes, domain.MemberChange{Kind: domain.MemberChangeRemove, TargetID: m.MemberID})
				}
			case strings.EqualFold(op.Op, "replace"):
				changes = append(changes, domain.MemberChange{Kind: domain.MemberChangeReplace, Members: normalized})
			default:
				changes = append(changes, domain.MemberChange{Kind: domain.MemberChangeAdd, Members: normalized})
			}
		default:
			scimError(c, http.StatusBadRequest, "invalidPath", "unsupported patch path: "+op.Path)
			return
		}
	}
	// 成员变更同样递增版本；整批在单个 uow 内提交，撤销不会被部分写入绕过。
	if err := r.groups.ApplyMemberChanges(c.Request.Context(), id, changes, group); err != nil {
		apiError(c, err)
		return
	}
	r.writeGroupResource(c, group)
}

// writeGroupResource 直接输出写入后的组资源（200），不经过 getGroup，
// 避免 PUT/PATCH 响应被 If-None-Match 判成 304。
func (r *Router) writeGroupResource(c *gin.Context, group *domain.SCIMGroup) {
	members, err := r.groups.ListMembers(c.Request.Context(), group.ID)
	if err != nil {
		apiError(c, err)
		return
	}
	resource := r.groupResource(c.Request.Context(), group, members, r.memberDisplays(c.Request.Context(), members))
	writeResource(c, http.StatusOK, resource, group.Version)
}

// filterValueInBrackets 从 members[value eq "..."] 形式的 path 中提取成员 ID。
// 关键字匹配大小写不敏感，但返回值保留 path 中的原始大小写：成员 ID 区分大小写，
// 调用方若先整体小写 path，含大写字母的成员将永远匹配不上（ADMIN-15）。
func filterValueInBrackets(path string) string {
	const key = "value eq "
	start := strings.Index(strings.ToLower(path), key)
	if start < 0 {
		return ""
	}
	value := strings.TrimSpace(path[start+len(key):])
	value = strings.Trim(value, `"']`)
	return strings.TrimSpace(value)
}

func parseMemberItems(raw any) ([]memberItem, bool) {
	switch value := raw.(type) {
	case nil:
		return nil, false
	case string:
		return []memberItem{{Value: value}}, true
	case map[string]any:
		item := memberItem{Value: extractValue(value, "value"), Type: extractValue(value, "type"), Display: extractValue(value, "display")}
		item.Ref = extractValue(value, "$ref")
		return []memberItem{item}, true
	case []any:
		out := make([]memberItem, 0, len(value))
		for _, entry := range value {
			items, ok := parseMemberItems(entry)
			if !ok {
				return nil, false
			}
			out = append(out, items...)
		}
		return out, true
	}
	return nil, false
}

func (r *Router) deleteGroup(c *gin.Context) {
	id := c.Param("id")
	group, err := r.groups.GetByID(c.Request.Context(), id)
	if err != nil {
		apiError(c, err)
		return
	}
	if !checkIfMatch(c, group.Version) {
		return
	}
	// If-Match 存在时版本判定必须与删除同事务，否则校验后、删除前的并发
	// 成员变更会被静默覆盖（ADMIN-19）。
	expected := ifMatchExpectation(c, group.Version)
	if err := r.groups.DeleteVersion(c.Request.Context(), id, expected); err != nil {
		apiError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
