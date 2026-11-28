package scim

import (
	"errors"
	"net/http"
	"strings"
	"time"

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

func userVersion(ext *domain.SCIMUserExt) int64 {
	if ext == nil || ext.Version < 1 {
		return 1
	}
	return ext.Version
}

func externalPtr(value string) *string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	v := strings.TrimSpace(value)
	return &v
}

func (r *Router) loadUserExt(c *gin.Context, userID string) (*domain.SCIMUserExt, error) {
	ext, err := r.userExts.GetByUserID(c.Request.Context(), userID)
	if errors.Is(err, repository.ErrNotFound) {
		tenantID, _ := domain.TenantIDFromContext(c.Request.Context())
		return &domain.SCIMUserExt{TenantID: tenantID, UserID: userID, Version: 1}, nil
	}
	return ext, err
}

func (r *Router) userResource(c *gin.Context, u *domain.User, ext *domain.SCIMUserExt) (scimUser, error) {
	given, family := nameParts(u.DisplayName)
	resource := scimUser{
		Schemas: []string{userSchema}, ID: u.ID, UserName: u.Username,
		DisplayName: u.DisplayName, Active: u.Status == "active",
		Name:              &name{Formatted: u.DisplayName, GivenName: given, FamilyName: family},
		ProfileURL:        u.AvatarURL,
		Title:             u.Title,
		UserType:          u.UserType,
		PreferredLanguage: u.PreferredLanguage,
		Locale:            u.Locale,
		Timezone:          u.Timezone,
		Meta:              newMeta("User", u.ID, u.CreatedAt, u.UpdatedAt, userVersion(ext)),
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
	groups, err := r.groups.ListGroupsForMember(c.Request.Context(), u.ID)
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

// allUsers 分批读取全部用户；SCIM 过滤与分页在资源层完成，保证 totalResults 准确。
func (r *Router) allUsers(c *gin.Context) ([]*domain.User, error) {
	out := make([]*domain.User, 0)
	for offset := 0; offset < maxResults; offset += 200 {
		rows, err := r.users.List(c.Request.Context(), offset, 200)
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

func (r *Router) listUsers(c *gin.Context) {
	users, err := r.allUsers(c)
	if err != nil {
		apiError(c, err)
		return
	}
	resources := make([]any, 0, len(users))
	for _, u := range users {
		ext, err := r.loadUserExt(c, u.ID)
		if err != nil {
			apiError(c, err)
			return
		}
		resource, err := r.userResource(c, u, ext)
		if err != nil {
			apiError(c, err)
			return
		}
		resources = append(resources, resource)
	}
	selected, err := selectResources(resources, c.Query("filter"), queryList(c, "attributes"), queryList(c, "excludedAttributes"), c.Query("sortBy"), c.Query("sortOrder"))
	if err != nil {
		scimError(c, http.StatusBadRequest, "invalidFilter", err.Error())
		return
	}
	start, count := pagination(c)
	writeList(c, pageSlice(selected, start, count), len(selected), start, count)
}

func (r *Router) createUser(c *gin.Context) {
	var in scimUser
	if !decode(c, &in) {
		return
	}
	externalID := externalPtr(in.ExternalID)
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
		password = randomToken(24)
	}
	username := strings.TrimSpace(in.UserName)
	if username == "" {
		username = email
	}
	if username == "" {
		username = phone
	}
	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" && in.Name != nil {
		displayName = strings.TrimSpace(in.Name.Formatted)
	}
	user, err := r.users.Create(c.Request.Context(), service.UserCreateInput{
		Username: username, Email: email, Phone: phone,
		Password: password, DisplayName: displayName,
		AvatarURL: in.ProfileURL, Title: in.Title, UserType: in.UserType,
		PreferredLanguage: in.PreferredLanguage, Locale: in.Locale, Timezone: in.Timezone,
	})
	if err != nil {
		apiError(c, err)
		return
	}
	ext := &domain.SCIMUserExt{TenantID: user.TenantID, UserID: user.ID, ExternalID: externalID}
	if err := r.userExts.Save(c.Request.Context(), ext); err != nil {
		apiError(c, err)
		return
	}
	resource, err := r.userResource(c, user, ext)
	if err != nil {
		apiError(c, err)
		return
	}
	c.Header("Location", "/scim/v2/Users/"+user.ID)
	writeResource(c, http.StatusCreated, resource, ext.Version)
}

func (r *Router) getUser(c *gin.Context) {
	u, err := r.users.Get(c.Request.Context(), c.Param("id"))
	if err != nil {
		apiError(c, err)
		return
	}
	ext, err := r.loadUserExt(c, u.ID)
	if err != nil {
		apiError(c, err)
		return
	}
	if checkIfNoneMatch(c, ext.Version) {
		notModified(c, ext.Version)
		return
	}
	resource, err := r.userResource(c, u, ext)
	if err != nil {
		apiError(c, err)
		return
	}
	writeResource(c, http.StatusOK, resource, ext.Version)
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
	ext, err := r.loadUserExt(c, userID)
	if err != nil {
		apiError(c, err)
		return
	}
	if checkIfNoneMatch(c, ext.Version) {
		notModified(c, ext.Version)
		return
	}
	resource, err := r.userResource(c, u, ext)
	if err != nil {
		apiError(c, err)
		return
	}
	writeResource(c, http.StatusOK, resource, ext.Version)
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
	ext, err := r.loadUserExt(c, id)
	if err != nil {
		apiError(c, err)
		return
	}
	if !checkIfMatch(c, ext.Version) {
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
	if username != existing.Username {
		if exists, err := r.userRepo.ExistsByUsername(c.Request.Context(), username); err != nil {
			apiError(c, err)
			return
		} else if exists {
			scimError(c, http.StatusConflict, "uniqueness", "userName already exists")
			return
		}
		mutated := *existing
		mutated.Username = username
		if err := r.userRepo.Update(c.Request.Context(), &mutated); err != nil {
			apiError(c, err)
			return
		}
	}
	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" && in.Name != nil {
		displayName = strings.TrimSpace(in.Name.Formatted)
	}
	// PUT 为整体替换：缺失的可空 Core 属性按空值清空。
	avatarURL, title, userType := in.ProfileURL, in.Title, in.UserType
	language, locale, timezone := in.PreferredLanguage, in.Locale, in.Timezone
	if _, err := r.users.Update(c.Request.Context(), id, service.UserUpdateInput{
		DisplayName: &displayName, AvatarURL: &avatarURL, Title: &title, UserType: &userType,
		PreferredLanguage: &language, Locale: &locale, Timezone: &timezone,
	}); err != nil {
		apiError(c, err)
		return
	}
	email := firstValue(in.Emails)
	if email != existing.Email {
		if err := r.setUserEmail(c, id, email); err != nil {
			apiError(c, err)
			return
		}
	}
	phone := firstValue(in.PhoneNumbers)
	if phone != existing.Phone {
		if err := r.setUserPhone(c, id, phone); err != nil {
			apiError(c, err)
			return
		}
	}
	if in.Active != (existing.Status == "active") {
		status := "suspended"
		if in.Active {
			status = "active"
		}
		if _, err := r.users.SetStatus(c.Request.Context(), id, status); err != nil {
			apiError(c, err)
			return
		}
	}
	if in.Password != "" {
		if err := r.users.ResetPassword(c.Request.Context(), id, in.Password); err != nil {
			apiError(c, err)
			return
		}
	}
	ext.ExternalID = externalID
	if err := r.userExts.Save(c.Request.Context(), ext); err != nil {
		apiError(c, err)
		return
	}
	r.getUser(c)
}

func (r *Router) setUserEmail(c *gin.Context, id, email string) error {
	if email == "" {
		u, err := r.userRepo.GetByID(c.Request.Context(), id)
		if err != nil {
			return err
		}
		u.Email = ""
		return r.userRepo.Update(c.Request.Context(), u)
	}
	_, err := r.users.BindEmail(c.Request.Context(), id, email)
	return err
}

func (r *Router) setUserPhone(c *gin.Context, id, phone string) error {
	if phone == "" {
		u, err := r.userRepo.GetByID(c.Request.Context(), id)
		if err != nil {
			return err
		}
		u.Phone = ""
		return r.userRepo.Update(c.Request.Context(), u)
	}
	_, err := r.users.BindPhone(c.Request.Context(), id, phone)
	return err
}

func (r *Router) patchUser(c *gin.Context) {
	id := c.Param("id")
	if _, err := r.users.Get(c.Request.Context(), id); err != nil {
		apiError(c, err)
		return
	}
	ext, err := r.loadUserExt(c, id)
	if err != nil {
		apiError(c, err)
		return
	}
	if !checkIfMatch(c, ext.Version) {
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
		if strings.TrimSpace(op.Path) == "" {
			fields, ok := op.Value.(map[string]any)
			if !ok {
				scimError(c, http.StatusBadRequest, "invalidSyntax", "path-less patch requires an object value")
				return
			}
			for key, value := range fields {
				if !r.applyUserPatch(c, id, patchOperation{Op: op.Op, Path: key, Value: value}) {
					return
				}
			}
			continue
		}
		if !r.applyUserPatch(c, id, op) {
			return
		}
	}
	// 任意属性变更都应递增 ETag，否则 If-None-Match / If-Match 语义不可靠。
	currentExt, err := r.loadUserExt(c, id)
	if err != nil {
		apiError(c, err)
		return
	}
	// Save 内部会把 version 递增到 existing+1。
	if err := r.userExts.Save(c.Request.Context(), currentExt); err != nil {
		apiError(c, err)
		return
	}
	r.getUser(c)
}

func validPatchOp(op string) bool {
	switch strings.ToLower(strings.TrimSpace(op)) {
	case "add", "replace", "remove":
		return true
	}
	return false
}

func (r *Router) applyUserPatch(c *gin.Context, id string, op patchOperation) bool {
	path := normalizeAttr(op.Path)
	remove := strings.EqualFold(op.Op, "remove")
	switch path {
	case "active":
		status := "suspended"
		if !remove && boolValue(op.Value) {
			status = "active"
		}
		if _, err := r.users.SetStatus(c.Request.Context(), id, status); err != nil {
			apiError(c, err)
			return false
		}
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
		if err := r.users.ResetPassword(c.Request.Context(), id, password); err != nil {
			apiError(c, err)
			return false
		}
	case "displayname", "nickname", "name.formatted", "name.familyname", "name.givenname":
		text, ok := op.Value.(string)
		if !ok {
			scimError(c, http.StatusBadRequest, "invalidValue", path+" must be a string")
			return false
		}
		if _, err := r.users.Update(c.Request.Context(), id, service.UserUpdateInput{DisplayName: &text}); err != nil {
			apiError(c, err)
			return false
		}
	case "emails", "emails.value":
		value := ""
		if !remove {
			value = extractValue(op.Value, "value")
			if value == "" {
				scimError(c, http.StatusBadRequest, "invalidValue", "email is required")
				return false
			}
		}
		if err := r.setUserEmail(c, id, value); err != nil {
			apiError(c, err)
			return false
		}
	case "phonenumbers", "phonenumbers.value":
		value := ""
		if !remove {
			value = extractValue(op.Value, "value")
			if value == "" {
				scimError(c, http.StatusBadRequest, "invalidValue", "phone is required")
				return false
			}
		}
		if err := r.setUserPhone(c, id, value); err != nil {
			apiError(c, err)
			return false
		}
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
		user, err := r.userRepo.GetByID(c.Request.Context(), id)
		if err != nil {
			apiError(c, err)
			return false
		}
		switch path {
		case "profileurl":
			user.AvatarURL = value
		case "title":
			user.Title = value
		case "usertype":
			user.UserType = value
		case "preferredlanguage":
			user.PreferredLanguage = value
		case "locale":
			user.Locale = value
		case "timezone":
			user.Timezone = value
		}
		user.UpdatedAt = time.Now().UTC()
		if err := r.userRepo.Update(c.Request.Context(), user); err != nil {
			apiError(c, err)
			return false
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
		ext, err := r.loadUserExt(c, id)
		if err != nil {
			apiError(c, err)
			return false
		}
		ext.ExternalID = externalID
		if err := r.userExts.Save(c.Request.Context(), ext); err != nil {
			apiError(c, err)
			return false
		}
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
		user, err := r.userRepo.GetByID(c.Request.Context(), id)
		if err != nil {
			apiError(c, err)
			return false
		}
		user.Username = strings.TrimSpace(username)
		if err := r.userRepo.Update(c.Request.Context(), user); err != nil {
			apiError(c, err)
			return false
		}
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
	ext, err := r.loadUserExt(c, id)
	if err != nil {
		apiError(c, err)
		return
	}
	if !checkIfMatch(c, ext.Version) {
		return
	}
	if err := r.users.Delete(c.Request.Context(), id); err != nil {
		apiError(c, err)
		return
	}
	_ = r.userExts.Delete(c.Request.Context(), id)
	c.Status(http.StatusNoContent)
}
