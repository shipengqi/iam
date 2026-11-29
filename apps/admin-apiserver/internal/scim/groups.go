package scim

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
)

func (r *Router) groupResource(c *gin.Context, group *domain.SCIMGroup, members []domain.SCIMGroupMember) scimGroup {
	resource := scimGroup{
		Schemas: []string{groupSchema}, ID: group.ID, DisplayName: group.DisplayName,
		Meta: newMeta("Group", group.ID, group.CreatedAt, group.UpdatedAt, group.Version),
	}
	if group.ExternalID != nil {
		resource.ExternalID = *group.ExternalID
	}
	resource.Members = make([]memberItem, 0, len(members))
	for _, m := range members {
		item := memberItem{Value: m.MemberID, Type: m.MemberType}
		if m.MemberType == "Group" {
			item.Ref = "/scim/v2/Groups/" + m.MemberID
			if child, err := r.groups.GetByID(c.Request.Context(), m.MemberID); err == nil {
				item.Display = child.DisplayName
			}
		} else {
			item.Ref = "/scim/v2/Users/" + m.MemberID
			if user, err := r.userRepo.GetByID(c.Request.Context(), m.MemberID); err == nil {
				item.Display = user.DisplayName
			}
		}
		resource.Members = append(resource.Members, item)
	}
	return resource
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

func (r *Router) allGroups(c *gin.Context) ([]*domain.SCIMGroup, error) {
	out := make([]*domain.SCIMGroup, 0)
	for offset := 0; offset < maxResults; offset += 200 {
		rows, err := r.groups.List(c.Request.Context(), offset, 200)
		if err != nil {
			return nil, err
		}
		for i := range rows {
			out = append(out, &rows[i])
		}
		if len(rows) < 200 {
			break
		}
	}
	return out, nil
}

func (r *Router) listGroups(c *gin.Context) {
	groups, err := r.allGroups(c)
	if err != nil {
		apiError(c, err)
		return
	}
	resources := make([]any, 0, len(groups))
	for _, group := range groups {
		members, err := r.groups.ListMembers(c.Request.Context(), group.ID)
		if err != nil {
			apiError(c, err)
			return
		}
		resources = append(resources, r.groupResource(c, group, members))
	}
	selected, err := selectResources(resources, c.Query("filter"), queryList(c, "attributes"), queryList(c, "excludedAttributes"), c.Query("sortBy"), c.Query("sortOrder"))
	if err != nil {
		scimError(c, http.StatusBadRequest, "invalidFilter", err.Error())
		return
	}
	start, count, err := pagination(c)
	if err != nil {
		scimError(c, http.StatusBadRequest, "invalidValue", "invalid pagination")
		return
	}
	writeList(c, pageSlice(selected, start, count), len(selected), start, count)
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
	if err := r.groups.Create(c.Request.Context(), group); err != nil {
		apiError(c, err)
		return
	}
	members, ok := r.normalizeMembers(c, group.ID, in.Members)
	if !ok {
		return
	}
	if err := r.groups.ReplaceMembers(c.Request.Context(), group.ID, members); err != nil {
		apiError(c, err)
		return
	}
	c.Header("Location", "/scim/v2/Groups/"+group.ID)
	writeResource(c, http.StatusCreated, r.groupResource(c, group, members), group.Version)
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
	writeResource(c, http.StatusOK, r.groupResource(c, group, members), group.Version)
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
	if err := r.groups.Update(c.Request.Context(), group); err != nil {
		apiError(c, err)
		return
	}
	if err := r.groups.ReplaceMembers(c.Request.Context(), id, members); err != nil {
		apiError(c, err)
		return
	}
	r.getGroup(c)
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
	for _, op := range in.Operations {
		if !validPatchOp(op.Op) {
			scimError(c, http.StatusBadRequest, "invalidValue", "unsupported patch op: "+op.Op)
			return
		}
		path := strings.ToLower(strings.TrimSpace(op.Path))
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
				targetID = filterValueInBrackets(path)
				if targetID == "" {
					scimError(c, http.StatusBadRequest, "invalidPath", "member filter requires value eq")
					return
				}
			}
			var normalized []domain.SCIMGroupMember
			if targetID != "" && remove {
				// 按 value 过滤的 remove 不需要 value 字段。
				normalized = []domain.SCIMGroupMember{{MemberID: targetID}}
			} else {
				raw, ok := parseMemberItems(op.Value)
				if !ok {
					scimError(c, http.StatusBadRequest, "invalidValue", "invalid member value")
					return
				}
				normalized, ok = r.normalizeMembers(c, id, raw)
				if !ok {
					return
				}
			}
			if targetID != "" && remove {
				if err := r.groups.RemoveMembers(c.Request.Context(), targetID); err != nil {
					apiError(c, err)
					return
				}
			} else if targetID != "" {
				if err := r.groups.RemoveMembers(c.Request.Context(), targetID); err != nil {
					apiError(c, err)
					return
				}
				if err := r.groups.AddMembers(c.Request.Context(), id, normalized); err != nil {
					apiError(c, err)
					return
				}
			} else if remove {
				for _, m := range normalized {
					if err := r.groups.RemoveMembers(c.Request.Context(), m.MemberID); err != nil {
						apiError(c, err)
						return
					}
				}
			} else if strings.EqualFold(op.Op, "replace") {
				if err := r.groups.ReplaceMembers(c.Request.Context(), id, normalized); err != nil {
					apiError(c, err)
					return
				}
			} else if err := r.groups.AddMembers(c.Request.Context(), id, normalized); err != nil {
				apiError(c, err)
				return
			}
		default:
			scimError(c, http.StatusBadRequest, "invalidPath", "unsupported patch path: "+op.Path)
			return
		}
	}
	// 成员变更同样递增版本，使 ETag / If-Match / If-None-Match 反映资源真实变化。
	if err := r.groups.Update(c.Request.Context(), group); err != nil {
		apiError(c, err)
		return
	}
	r.getGroup(c)
}

func filterValueInBrackets(path string) string {
	start := strings.Index(path, "value eq ")
	if start < 0 {
		return ""
	}
	value := strings.TrimSpace(path[start+len("value eq "):])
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
	if err := r.groups.Delete(c.Request.Context(), id); err != nil {
		apiError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
