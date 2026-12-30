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

func nameParts(display string) (string, string) {
	fields := strings.Fields(display)
	if len(fields) == 0 {
		return "", ""
	}
	if len(fields) == 1 {
		return fields[0], ""
	}
	return fields[0], strings.Join(fields[1:], " ")
}

func userVersion(u *domain.User) int64 {
	if u == nil || u.Version < 1 {
		return 1
	}
	return u.Version
}

func externalPtr(value string) *string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	v := strings.TrimSpace(value)
	return &v
}

func userResourceFromRecord(rec service.SCIMUserRecord) scimUser {
	u := &rec.User
	given, family := nameParts(u.DisplayName)
	resource := scimUser{
		Schemas: []string{userSchema}, ID: u.ID, UserName: u.Username,
		DisplayName: u.DisplayName, Active: u.CanAuthenticate(),
		Name:              &name{Formatted: u.DisplayName, GivenName: given, FamilyName: family},
		ProfileURL:        u.AvatarURL,
		Title:             u.Title,
		UserType:          u.UserType,
		PreferredLanguage: u.PreferredLanguage,
		Locale:            u.Locale,
		Timezone:          u.Timezone,
		Meta:              newMeta("User", u.ID, u.CreatedAt, u.UpdatedAt, userVersion(u)),
	}
	if rec.Ext != nil && rec.Ext.ExternalID != nil {
		resource.ExternalID = *rec.Ext.ExternalID
	}
	if u.Email != "" {
		resource.Emails = []valueItem{{Value: u.Email, Primary: true, Type: "work"}}
	}
	if u.Phone != "" {
		resource.PhoneNumbers = []valueItem{{Value: u.Phone, Primary: true, Type: "mobile"}}
	}
	resource.Groups = make([]memberItem, 0, len(rec.Groups))
	for _, group := range rec.Groups {
		resource.Groups = append(resource.Groups, memberItem{
			Value: group.ID, Ref: "/scim/v2/Groups/" + group.ID,
			Type: "Group", Display: group.DisplayName,
		})
	}
	return resource
}

// userSource 委托 SCIMProvisioner.ListUsers 批量读取用户、扩展属性与直接组归属（零 N+1）。
type userSource struct{ provisioner *service.SCIMProvisioner }

func (s *userSource) All(ctx context.Context) ([]any, error) {
	out := make([]any, 0)
	for offset := 0; ; offset += scanBatch {
		records, err := s.provisioner.ListUsers(ctx, offset, scanBatch)
		if err != nil {
			return nil, err
		}
		for _, rec := range records {
			out = append(out, userResourceFromRecord(rec))
		}
		if len(records) < scanBatch {
			break
		}
	}
	return out, nil
}

// listPage 将可精确下推的过滤/排序/分页交给仓储 SQL；不支持的表达式返回
// supported=false，由 queryLister 回退到 All。
func (s *userSource) listPage(ctx context.Context, query pageQuery) (pageResult, bool, error) {
	page, supported, err := s.provisioner.QueryUsers(ctx, service.SCIMListQuery{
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
		resources = append(resources, userResourceFromRecord(rec))
	}
	return pageResult{resources: resources, total: page.Total}, true, nil
}

func (r *Router) listUsers(c *gin.Context) {
	criteria, err := criteriaFromRequest(c)
	if err != nil {
		scimError(c, http.StatusBadRequest, "invalidValue", "invalid pagination")
		return
	}
	page, err := r.userLister.List(c.Request.Context(), criteria)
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

func displayNameFromSCIM(displayName string, n *name) string {
	if s := strings.TrimSpace(displayName); s != "" {
		return s
	}
	if n == nil {
		return ""
	}
	if s := strings.TrimSpace(n.Formatted); s != "" {
		return s
	}
	parts := make([]string, 0, 2)
	if g := strings.TrimSpace(n.GivenName); g != "" {
		parts = append(parts, g)
	}
	if f := strings.TrimSpace(n.FamilyName); f != "" {
		parts = append(parts, f)
	}
	return strings.Join(parts, " ")
}

func (r *Router) createUser(c *gin.Context) {
	var in struct {
		scimUser
		Active *bool `json:"active"`
	}
	if !decode(c, &in) {
		return
	}
	email := firstValue(in.Emails)
	phone := firstValue(in.PhoneNumbers)
	password := in.Password
	if password == "" {
		password = service.NewSecretToken(24)
	}
	username := strings.TrimSpace(in.UserName)
	if username == "" {
		username = email
	}
	if username == "" {
		username = phone
	}
	status := domain.AccountActive
	if in.Active != nil && !*in.Active {
		status = domain.AccountSuspended
	}
	rec, err := r.provisioner.CreateUser(c.Request.Context(), service.UserCreateInput{
		Username: username, Email: email, Phone: phone,
		Password: password, DisplayName: displayNameFromSCIM(in.DisplayName, in.Name),
		AvatarURL: in.ProfileURL, Title: in.Title, UserType: in.UserType,
		PreferredLanguage: in.PreferredLanguage, Locale: in.Locale, Timezone: in.Timezone,
		Status: status, AllowUsernameOnly: true,
	}, externalPtr(in.ExternalID))
	if err != nil {
		apiError(c, err)
		return
	}
	c.Header("Location", "/scim/v2/Users/"+rec.User.ID)
	writeResource(c, http.StatusCreated, userResourceFromRecord(rec), rec.User.Version)
}

func (r *Router) getUser(c *gin.Context) {
	rec, err := r.provisioner.GetUser(c.Request.Context(), c.Param("id"))
	if err != nil {
		apiError(c, err)
		return
	}
	if checkIfNoneMatch(c, rec.User.Version) {
		notModified(c, rec.User.Version)
		return
	}
	writeResource(c, http.StatusOK, projectSingleResource(c, userResourceFromRecord(rec)), rec.User.Version)
}

func projectSingleResource(c *gin.Context, resource any) any {
	attrs := queryList(c, "attributes")
	excluded := queryList(c, "excludedAttributes")
	if len(attrs) == 0 && len(excluded) == 0 {
		return resource
	}
	projected, err := projectResource(resource, attrs, excluded)
	if err != nil {
		return resource
	}
	return projected
}

// getMe 返回 SCIM Token 绑定的用户；未绑定时保持 404 noTarget。
func (r *Router) getMe(c *gin.Context) {
	userID, _ := domain.UserIDFromContext(c.Request.Context())
	if userID == "" {
		scimError(c, http.StatusNotFound, "noTarget", "SCIM token is not bound to a user subject")
		return
	}
	rec, err := r.provisioner.GetUser(c.Request.Context(), userID)
	if err != nil {
		apiError(c, err)
		return
	}
	if checkIfNoneMatch(c, rec.User.Version) {
		notModified(c, rec.User.Version)
		return
	}
	writeResource(c, http.StatusOK, projectSingleResource(c, userResourceFromRecord(rec)), rec.User.Version)
}

type patchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

type patchRequest struct {
	Schemas    []string         `json:"schemas"`
	Operations []patchOperation `json:"Operations"`
}

// putUser 实现 RFC 7644 PUT 整体替换：未提供的可空属性视为清空。
func (r *Router) putUser(c *gin.Context) {
	id := c.Param("id")
	existing, err := r.provisioner.GetUser(c.Request.Context(), id)
	if err != nil {
		apiError(c, err)
		return
	}
	if !checkIfMatch(c, existing.User.Version) {
		return
	}
	var in scimUser
	if !decode(c, &in) {
		return
	}
	username := strings.TrimSpace(in.UserName)
	if username == "" {
		username = firstValue(in.Emails)
	}
	if username == "" {
		username = firstValue(in.PhoneNumbers)
	}
	if username == "" {
		scimError(c, http.StatusBadRequest, "invalidValue", "userName is required")
		return
	}
	displayName := displayNameFromSCIM(in.DisplayName, in.Name)
	avatarURL, title, userType := in.ProfileURL, in.Title, in.UserType
	language, locale, timezone := in.PreferredLanguage, in.Locale, in.Timezone
	email := firstValue(in.Emails)
	phone := firstValue(in.PhoneNumbers)
	status := domain.AccountSuspended
	if in.Active {
		status = domain.AccountActive
	}
	replace := service.UserReplaceInput{
		Username: &username, Email: &email, Phone: &phone,
		DisplayName: &displayName, AvatarURL: &avatarURL, Title: &title, UserType: &userType,
		PreferredLanguage: &language, Locale: &locale, Timezone: &timezone,
		Status: &status, UpdateExternalID: true, ExternalID: externalPtr(in.ExternalID),
		Force: true, ExpectedVersion: ifMatchExpectation(c, existing.User.Version),
	}
	if in.Password != "" {
		replace.Password = &in.Password
	}
	rec, err := r.provisioner.ReplaceUser(c.Request.Context(), id, replace)
	if err != nil {
		apiError(c, err)
		return
	}
	writeResource(c, http.StatusOK, userResourceFromRecord(rec), userVersion(&rec.User))
}

func (r *Router) patchUser(c *gin.Context) {
	id := c.Param("id")
	existing, err := r.provisioner.GetUser(c.Request.Context(), id)
	if err != nil {
		apiError(c, err)
		return
	}
	if !checkIfMatch(c, existing.User.Version) {
		return
	}
	var in patchRequest
	if !decode(c, &in) {
		return
	}
	replace := service.UserReplaceInput{
		Force:           true,
		ExpectedVersion: ifMatchExpectation(c, existing.User.Version),
	}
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
				if !applyUserPatch(c, &replace, patchOperation{Op: op.Op, Path: key, Value: value}) {
					return
				}
			}
			continue
		}
		if !applyUserPatch(c, &replace, op) {
			return
		}
	}
	rec, err := r.provisioner.ReplaceUser(c.Request.Context(), id, replace)
	if err != nil {
		apiError(c, err)
		return
	}
	writeResource(c, http.StatusOK, userResourceFromRecord(rec), userVersion(&rec.User))
}

func validPatchOp(op string) bool {
	switch strings.ToLower(strings.TrimSpace(op)) {
	case "add", "replace", "remove":
		return true
	}
	return false
}

// applyUserPatch 纯协议解析：把一次 PATCH 操作折叠进 UserReplaceInput，不触碰存储。
func applyUserPatch(c *gin.Context, replace *service.UserReplaceInput, op patchOperation) bool {
	path := normalizeAttr(op.Path)
	remove := strings.EqualFold(op.Op, "remove")
	switch path {
	case "active":
		status := domain.AccountSuspended
		if !remove && boolValue(op.Value) {
			status = domain.AccountActive
		}
		replace.Status = &status
	case "password":
		if remove {
			scimError(c, http.StatusBadRequest, "mutability", "password cannot be removed")
			return false
		}
		password, ok := op.Value.(string)
		if !ok || password == "" {
			scimError(c, http.StatusBadRequest, "invalidValue", "password must be a non-empty string")
			return false
		}
		replace.Password = &password
	case "displayname", "nickname", "name.formatted", "name.familyname", "name.givenname":
		if remove {
			empty := ""
			replace.DisplayName = &empty
			return true
		}
		text, ok := op.Value.(string)
		if !ok {
			scimError(c, http.StatusBadRequest, "invalidValue", path+" must be a string")
			return false
		}
		replace.DisplayName = &text
	case "emails", "emails.value":
		value := ""
		if !remove {
			value = extractValue(op.Value, "value")
			if value == "" {
				scimError(c, http.StatusBadRequest, "invalidValue", "email is required")
				return false
			}
		}
		replace.Email = &value
	case "phonenumbers", "phonenumbers.value":
		value := ""
		if !remove {
			value = extractValue(op.Value, "value")
			if value == "" {
				scimError(c, http.StatusBadRequest, "invalidValue", "phone is required")
				return false
			}
		}
		replace.Phone = &value
	case "profileurl", "title", "usertype", "preferredlanguage", "locale", "timezone":
		value := ""
		if !remove {
			value = strings.TrimSpace(extractValue(op.Value, "value"))
			if value == "" {
				if text, ok := op.Value.(string); ok {
					value = strings.TrimSpace(text)
				}
			}
		}
		switch path {
		case "profileurl":
			replace.AvatarURL = &value
		case "title":
			replace.Title = &value
		case "usertype":
			replace.UserType = &value
		case "preferredlanguage":
			replace.PreferredLanguage = &value
		case "locale":
			replace.Locale = &value
		case "timezone":
			replace.Timezone = &value
		}
	case "externalid":
		var externalID *string
		if !remove {
			value := extractValue(op.Value, "value")
			if value == "" {
				if text, ok := op.Value.(string); ok {
					value = text
				}
			}
			externalID = externalPtr(value)
		}
		replace.UpdateExternalID = true
		replace.ExternalID = externalID
	case "username":
		if remove {
			scimError(c, http.StatusBadRequest, "mutability", "userName cannot be removed")
			return false
		}
		username, ok := op.Value.(string)
		if !ok || strings.TrimSpace(username) == "" {
			scimError(c, http.StatusBadRequest, "invalidValue", "userName must be a non-empty string")
			return false
		}
		replace.Username = &username
	default:
		scimError(c, http.StatusBadRequest, "invalidPath", "unsupported patch path: "+op.Path)
		return false
	}
	return true
}

func boolValue(raw any) bool {
	switch v := raw.(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true")
	case map[string]any:
		if b, ok := v["value"].(bool); ok {
			return b
		}
	}
	return false
}

func (r *Router) deleteUser(c *gin.Context) {
	id := c.Param("id")
	rec, err := r.provisioner.GetUser(c.Request.Context(), id)
	if err != nil {
		apiError(c, err)
		return
	}
	if !checkIfMatch(c, rec.User.Version) {
		return
	}
	if err := r.provisioner.DeleteUser(c.Request.Context(), id, ifMatchExpectation(c, rec.User.Version)); err != nil {
		apiError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
