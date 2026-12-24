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

// userVersion 返回 SCIM 用户 ETag。真相源是 users.version（与 admin UI 写路径
// 共用），因此经管理端改用户也会推进 SCIM 的 If-Match，不会用陈旧视图覆盖。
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

func (r *Router) loadUserExt(ctx context.Context, userID string) (*domain.SCIMUserExt, error) {
	ext, err := r.userExts.GetByUserID(ctx, userID)
	if errors.Is(err, repository.ErrNotFound) {
		tenantID, _ := domain.TenantIDFromContext(ctx)
		return &domain.SCIMUserExt{TenantID: tenantID, UserID: userID}, nil
	}
	return ext, err
}

func (r *Router) userResource(ctx context.Context, u *domain.User, ext *domain.SCIMUserExt) (scimUser, error) {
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
	if ext != nil && ext.ExternalID != nil {
		resource.ExternalID = *ext.ExternalID
	}
	if u.Email != "" {
		resource.Emails = []valueItem{{Value: u.Email, Primary: true, Type: "work"}}
	}
	if u.Phone != "" {
		resource.PhoneNumbers = []valueItem{{Value: u.Phone, Primary: true, Type: "mobile"}}
	}
	// User.groups 来自 scim_group_members 的直接成员关系（不传递、不映射 orgs）。
	groups, err := r.groups.ListGroupsForMember(ctx, u.ID)
	if err != nil {
		return scimUser{}, err
	}
	resource.Groups = make([]memberItem, 0, len(groups))
	for _, group := range groups {
		resource.Groups = append(resource.Groups, memberItem{
			Value: group.ID, Ref: "/scim/v2/Groups/" + group.ID,
			Type: "Group", Display: group.DisplayName,
		})
	}
	return resource, nil
}

// userSource 是用户集合的查询 adapter：分批读到全集耗尽，再逐行加载扩展与
// 直接组关系。扫描与 N+1 都留在这里，查询语义留在 module 内。
type userSource struct{ router *Router }

func (s *userSource) All(ctx context.Context) ([]any, error) {
	out := make([]any, 0)
	for offset := 0; ; offset += scanBatch {
		rows, err := s.router.users.List(ctx, offset, scanBatch)
		if err != nil {
			return nil, err
		}
		for i := range rows {
			u := &rows[i]
			ext, err := s.router.loadUserExt(ctx, u.ID)
			if err != nil {
				return nil, err
			}
			resource, err := s.router.userResource(ctx, u, ext)
			if err != nil {
				return nil, err
			}
			out = append(out, resource)
		}
		if len(rows) < scanBatch {
			break
		}
	}
	return out, nil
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

// displayNameFromSCIM 按 displayName → name.formatted → givenName+familyName 顺序派生展示名。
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
	externalID := externalPtr(in.ExternalID)
	var ext *domain.SCIMUserExt
	if externalID != nil {
		if _, err := r.userExts.GetByExternalID(c.Request.Context(), *externalID); err == nil {
			scimError(c, http.StatusConflict, "uniqueness", "externalId already exists")
			return
		} else if !errors.Is(err, repository.ErrNotFound) {
			apiError(c, err)
			return
		}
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
	displayName := displayNameFromSCIM(in.DisplayName, in.Name)
	status := domain.AccountActive
	if in.Active != nil && !*in.Active {
		status = domain.AccountSuspended
	}
	user, err := r.users.CreateWith(c.Request.Context(), service.UserCreateInput{
		Username: username, Email: email, Phone: phone,
		Password: password, DisplayName: displayName,
		AvatarURL: in.ProfileURL, Title: in.Title, UserType: in.UserType,
		PreferredLanguage: in.PreferredLanguage, Locale: in.Locale, Timezone: in.Timezone,
		Status: status, AllowUsernameOnly: true,
	}, func(ctx context.Context, created *domain.User) error {
		// ext 行与账号同事务提交：分开写会留下「账号在、供给属性缺」的半成品。
		ext = &domain.SCIMUserExt{TenantID: created.TenantID, UserID: created.ID, ExternalID: externalID}
		return r.userExts.Save(ctx, ext)
	})
	if err != nil {
		apiError(c, err)
		return
	}
	resource, err := r.userResource(c.Request.Context(), user, ext)
	if err != nil {
		apiError(c, err)
		return
	}
	c.Header("Location", "/scim/v2/Users/"+user.ID)
	writeResource(c, http.StatusCreated, resource, user.Version)
}

func (r *Router) getUser(c *gin.Context) {
	u, err := r.users.Get(c.Request.Context(), c.Param("id"))
	if err != nil {
		apiError(c, err)
		return
	}
	ext, err := r.loadUserExt(c.Request.Context(), u.ID)
	if err != nil {
		apiError(c, err)
		return
	}
	if checkIfNoneMatch(c, u.Version) {
		notModified(c, u.Version)
		return
	}
	resource, err := r.userResource(c.Request.Context(), u, ext)
	if err != nil {
		apiError(c, err)
		return
	}
	writeResource(c, http.StatusOK, projectSingleResource(c, resource), u.Version)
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
	u, err := r.users.Get(c.Request.Context(), userID)
	if err != nil {
		apiError(c, err)
		return
	}
	ext, err := r.loadUserExt(c.Request.Context(), userID)
	if err != nil {
		apiError(c, err)
		return
	}
	if checkIfNoneMatch(c, u.Version) {
		notModified(c, u.Version)
		return
	}
	resource, err := r.userResource(c.Request.Context(), u, ext)
	if err != nil {
		apiError(c, err)
		return
	}
	writeResource(c, http.StatusOK, projectSingleResource(c, resource), u.Version)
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
	existing, err := r.users.Get(c.Request.Context(), id)
	if err != nil {
		apiError(c, err)
		return
	}
	ext, err := r.loadUserExt(c.Request.Context(), id)
	if err != nil {
		apiError(c, err)
		return
	}
	if !checkIfMatch(c, existing.Version) {
		return
	}
	var in scimUser
	if !decode(c, &in) {
		return
	}
	externalID := externalPtr(in.ExternalID)
	if externalID != nil {
		if other, err := r.userExts.GetByExternalID(c.Request.Context(), *externalID); err == nil && other.UserID != id {
			scimError(c, http.StatusConflict, "uniqueness", "externalId already exists")
			return
		} else if err != nil && !errors.Is(err, repository.ErrNotFound) {
			apiError(c, err)
			return
		}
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
	// PUT 为整体替换：缺失的可空 Core 属性按空值清空。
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
		Status: &status, Force: true, ExpectedVersion: ifMatchExpectation(c, existing.Version),
		WithinTx: func(ctx context.Context) error {
			ext.ExternalID = externalID
			return r.userExts.Save(ctx, ext)
		},
	}
	if in.Password != "" {
		replace.Password = &in.Password
	}
	updated, err := r.users.Replace(c.Request.Context(), id, replace)
	if err != nil {
		apiError(c, err)
		return
	}
	// PUT/PATCH 直接渲染写入后的资源，不复用 getX：GET 语义会消费
	// If-None-Match 并返回 304，写请求必须返回 200 与新版本。
	resource, err := r.userResource(c.Request.Context(), updated, ext)
	if err != nil {
		apiError(c, err)
		return
	}
	writeResource(c, http.StatusOK, resource, userVersion(updated))
}

func (r *Router) patchUser(c *gin.Context) {
	id := c.Param("id")
	existing, err := r.users.Get(c.Request.Context(), id)
	if err != nil {
		apiError(c, err)
		return
	}
	if !checkIfMatch(c, existing.Version) {
		return
	}
	var in patchRequest
	if !decode(c, &in) {
		return
	}
	replace := service.UserReplaceInput{
		Force:           true,
		ExpectedVersion: ifMatchExpectation(c, existing.Version),
	}
	var ext *domain.SCIMUserExt
	var extChanged bool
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
				if !r.applyUserPatch(c, id, &replace, &ext, &extChanged, patchOperation{Op: op.Op, Path: key, Value: value}) {
					return
				}
			}
			continue
		}
		if !r.applyUserPatch(c, id, &replace, &ext, &extChanged, op) {
			return
		}
	}
	if extChanged {
		replace.WithinTx = func(ctx context.Context) error { return r.userExts.Save(ctx, ext) }
	}
	// 一个 PATCH 只提交一次：Core 字段、扩展行、版本与审计在同一事务内完成。
	updated, err := r.users.Replace(c.Request.Context(), id, replace)
	if err != nil {
		apiError(c, err)
		return
	}
	if ext == nil {
		ext, err = r.loadUserExt(c.Request.Context(), id)
		if err != nil {
			apiError(c, err)
			return
		}
	}
	resource, err := r.userResource(c.Request.Context(), updated, ext)
	if err != nil {
		apiError(c, err)
		return
	}
	writeResource(c, http.StatusOK, resource, userVersion(updated))
}

func validPatchOp(op string) bool {
	switch strings.ToLower(strings.TrimSpace(op)) {
	case "add", "replace", "remove":
		return true
	}
	return false
}

// applyUserPatch 只把一次 PATCH 操作折叠进待提交的 UserReplaceInput，
// 不自行写库。所有操作收集完毕后由 Replace 一次提交。
func (r *Router) applyUserPatch(c *gin.Context, id string, replace *service.UserReplaceInput, ext **domain.SCIMUserExt, extChanged *bool, op patchOperation) bool {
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
		// SCIM 供应接口为管理通道，改密不校验旧密码。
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
			if other, err := r.userExts.GetByExternalID(c.Request.Context(), value); err == nil && other.UserID != id {
				scimError(c, http.StatusConflict, "uniqueness", "externalId already exists")
				return false
			} else if err != nil && !errors.Is(err, repository.ErrNotFound) {
				apiError(c, err)
				return false
			}
			externalID = externalPtr(value)
		}
		loaded, err := r.loadUserExt(c.Request.Context(), id)
		if err != nil {
			apiError(c, err)
			return false
		}
		loaded.ExternalID = externalID
		*ext, *extChanged = loaded, true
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
	u, err := r.users.Get(c.Request.Context(), id)
	if err != nil {
		apiError(c, err)
		return
	}
	if !checkIfMatch(c, u.Version) {
		return
	}
	// If-Match 存在时把读到的版本带进删除事务：判定与写入之间被并发写入
	// 推进版本时删除不命中，返回冲突而不是删掉调用方没看到的那一代（ADMIN-19）。
	expected := ifMatchExpectation(c, u.Version)
	if err := r.users.DeleteWithVersion(c.Request.Context(), id, expected, func(ctx context.Context) error {
		// ext 行可能从未创建（管理面建的账号没有供给属性），缺行不是删除失败。
		if err := r.userExts.Delete(ctx, id); err != nil && !errors.Is(err, repository.ErrNotFound) {
			return err
		}
		return nil
	}); err != nil {
		apiError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
