package scim

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
)

func groupResourceFromRecord(rec service.SCIMGroupRecord) scimGroup {
	group := &rec.Group
	resource := scimGroup{
		Schemas: []string{groupSchema}, ID: group.ID, DisplayName: group.DisplayName,
		Meta: newMeta("Group", group.ID, group.CreatedAt, group.UpdatedAt, group.Version),
	}
	if group.ExternalID != nil {
		resource.ExternalID = *group.ExternalID
	}
	resource.Members = make([]memberItem, 0, len(rec.Members))
	for _, m := range rec.Members {
		item := memberItem{Value: m.MemberID, Type: m.MemberType, Display: rec.Displays[m.MemberID]}
		if m.MemberType == "Group" {
			item.Ref = "/scim/v2/Groups/" + m.MemberID
		} else {
			item.Ref = "/scim/v2/Users/" + m.MemberID
		}
		resource.Members = append(resource.Members, item)
	}
	return resource
}

// toMemberRefs 纯协议解析：从 SCIM JSON 的 value/$ref/type 抽出成员引用，
// 成员存在性、自引用与环检测交由 service.SCIMProvisioner 统一执行。
func toMemberRefs(raw []memberItem) []service.SCIMMemberRef {
	out := make([]service.SCIMMemberRef, 0, len(raw))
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
		out = append(out, service.SCIMMemberRef{Value: value, Type: memberType})
	}
	return out
}

type groupSource struct{ provisioner *service.SCIMProvisioner }

func (s *groupSource) All(ctx context.Context) ([]any, error) {
	out := make([]any, 0)
	for offset := 0; ; offset += scanBatch {
		records, err := s.provisioner.ListGroups(ctx, offset, scanBatch)
		if err != nil {
			return nil, err
		}
		for _, rec := range records {
			out = append(out, groupResourceFromRecord(rec))
		}
		if len(records) < scanBatch {
			break
		}
	}
	return out, nil
}

func (s *groupSource) listPage(ctx context.Context, query pageQuery) (pageResult, bool, error) {
	page, supported, err := s.provisioner.QueryGroups(ctx, service.SCIMListQuery{
		Filter:    toServiceFilter(query.node),
		SortBy:    query.sortBy,
		SortOrder: query.sortOrder,
		Offset:    query.offset,
		Limit:     query.limit,
	})
	if err != nil || !supported {
		return pageResult{}, supported, err
	}
	resources := make([]any, 0, len(page.Records))
	for _, rec := range page.Records {
		resources = append(resources, groupResourceFromRecord(rec))
	}
	return pageResult{resources: resources, total: page.Total}, true, nil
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
	rec, err := r.provisioner.CreateGroup(c.Request.Context(), in.DisplayName, externalPtr(in.ExternalID), toMemberRefs(in.Members))
	if err != nil {
		apiError(c, err)
		return
	}
	c.Header("Location", "/scim/v2/Groups/"+rec.Group.ID)
	writeResource(c, http.StatusCreated, groupResourceFromRecord(rec), rec.Group.Version)
}

func (r *Router) getGroup(c *gin.Context) {
	rec, err := r.provisioner.GetGroup(c.Request.Context(), c.Param("id"))
	if err != nil {
		apiError(c, err)
		return
	}
	if checkIfNoneMatch(c, rec.Group.Version) {
		notModified(c, rec.Group.Version)
		return
	}
	writeResource(c, http.StatusOK, projectSingleResource(c, groupResourceFromRecord(rec)), rec.Group.Version)
}

func (r *Router) putGroup(c *gin.Context) {
	id := c.Param("id")
	existing, err := r.provisioner.GetGroup(c.Request.Context(), id)
	if err != nil {
		apiError(c, err)
		return
	}
	if !checkIfMatch(c, existing.Group.Version) {
		return
	}
	var in scimGroup
	if !decode(c, &in) {
		return
	}
	rec, err := r.provisioner.ReplaceGroup(
		c.Request.Context(), id, ifMatchExpectation(c, existing.Group.Version),
		in.DisplayName, externalPtr(in.ExternalID), toMemberRefs(in.Members),
	)
	if err != nil {
		apiError(c, err)
		return
	}
	writeResource(c, http.StatusOK, groupResourceFromRecord(rec), rec.Group.Version)
}

func (r *Router) patchGroup(c *gin.Context) {
	id := c.Param("id")
	existing, err := r.provisioner.GetGroup(c.Request.Context(), id)
	if err != nil {
		apiError(c, err)
		return
	}
	if !checkIfMatch(c, existing.Group.Version) {
		return
	}
	var in patchRequest
	if !decode(c, &in) {
		return
	}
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
	var patch service.SCIMGroupPatch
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
			trimmed := strings.TrimSpace(text)
			patch.DisplayName = &trimmed
		case path == "externalid":
			patch.UpdateExternalID = true
			if remove {
				patch.ExternalID = nil
			} else {
				externalID := externalPtr(extractValue(op.Value, "value"))
				if externalID == nil {
					if text, ok := op.Value.(string); ok {
						externalID = externalPtr(text)
					}
				}
				patch.ExternalID = externalID
			}
		case path == "members" || path == "members.value" || strings.HasPrefix(path, "members["):
			targetID := ""
			if strings.HasPrefix(path, "members[") {
				targetID = filterValueInBrackets(rawPath)
				if targetID == "" {
					scimError(c, http.StatusBadRequest, "invalidPath", "member filter requires value eq")
					return
				}
			}
			if targetID != "" && remove {
				patch.MemberOps = append(patch.MemberOps, service.SCIMGroupPatchOp{Kind: domain.MemberChangeRemove, TargetID: targetID})
				continue
			}
			if remove && targetID == "" && op.Value == nil {
				patch.MemberOps = append(patch.MemberOps, service.SCIMGroupPatchOp{Kind: domain.MemberChangeReplace})
				continue
			}
			raw, ok := parseMemberItems(op.Value)
			if !ok {
				scimError(c, http.StatusBadRequest, "invalidValue", "invalid member value")
				return
			}
			refs := toMemberRefs(raw)
			switch {
			case targetID != "":
				patch.MemberOps = append(patch.MemberOps,
					service.SCIMGroupPatchOp{Kind: domain.MemberChangeRemove, TargetID: targetID},
					service.SCIMGroupPatchOp{Kind: domain.MemberChangeAdd, Members: refs})
			case remove:
				for _, ref := range refs {
					patch.MemberOps = append(patch.MemberOps, service.SCIMGroupPatchOp{Kind: domain.MemberChangeRemove, TargetID: ref.Value})
				}
			case strings.EqualFold(op.Op, "replace"):
				patch.MemberOps = append(patch.MemberOps, service.SCIMGroupPatchOp{Kind: domain.MemberChangeReplace, Members: refs})
			default:
				patch.MemberOps = append(patch.MemberOps, service.SCIMGroupPatchOp{Kind: domain.MemberChangeAdd, Members: refs})
			}
		default:
			scimError(c, http.StatusBadRequest, "invalidPath", "unsupported patch path: "+op.Path)
			return
		}
	}
	rec, err := r.provisioner.PatchGroup(c.Request.Context(), id, ifMatchExpectation(c, existing.Group.Version), patch)
	if err != nil {
		apiError(c, err)
		return
	}
	writeResource(c, http.StatusOK, groupResourceFromRecord(rec), rec.Group.Version)
}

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
	existing, err := r.provisioner.GetGroup(c.Request.Context(), id)
	if err != nil {
		apiError(c, err)
		return
	}
	if !checkIfMatch(c, existing.Group.Version) {
		return
	}
	if err := r.provisioner.DeleteGroup(c.Request.Context(), id, ifMatchExpectation(c, existing.Group.Version)); err != nil {
		apiError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
