package repository

import (
	"context"
	"strings"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// SCIMFilter 是 SCIM 查询 module 编译后的过滤 AST，属性名已归一化为小写。
// repository 只按固定属性映射生成参数化 SQL，不接受原始 filter 字符串。
type SCIMFilter struct {
	Logic string
	Attr  string
	Op    string
	Value string
	Left  *SCIMFilter
	Right *SCIMFilter
}

// SCIMListQuery 是一次可下推到 SQL 的 SCIM 集合查询意图。
// SortBy 使用 normalizeAttr 后的小写属性路径；Offset 为 0 基偏移。
type SCIMListQuery struct {
	Filter    *SCIMFilter
	SortBy    string
	SortOrder string
	Offset    int
	Limit     int
}

type SCIMUserQueryResult struct {
	Users []domain.User
	Total int
}

type SCIMGroupQueryResult struct {
	Groups []domain.SCIMGroup
	Total  int
}

// SCIMUserQueryer 是 UserRepository 的可选下推能力。不实现它的仓储
// （例如内存测试仓储）由查询 module 回退到 Source.All，语义保持一致。
type SCIMUserQueryer interface {
	QuerySCIMUsers(ctx context.Context, query SCIMListQuery) (SCIMUserQueryResult, bool, error)
}

// SCIMGroupQueryer 是 SCIMGroupRepository 的可选下推能力。
type SCIMGroupQueryer interface {
	QuerySCIMGroups(ctx context.Context, query SCIMListQuery) (SCIMGroupQueryResult, bool, error)
}

const (
	scimUserExtJoin = "LEFT JOIN scim_user_ext e ON e.user_id = users.id AND e.tenant_id = users.tenant_id AND e.deleted_at IS NULL"
	scimGroupByUser = "scim_group_members m JOIN scim_groups g ON g.id = m.group_id AND g.tenant_id = m.tenant_id"
)

// QuerySCIMUsers 将 SCIM 过滤、排序、分页与总数下推到 users 表；无法精确
// 保持语义的表达式返回 supported=false，由上层回退到全量扫描路径。
func (r *GormUserRepository) QuerySCIMUsers(ctx context.Context, query SCIMListQuery) (SCIMUserQueryResult, bool, error) {
	spec, err := db.TenantOf(ctx, "users")
	if err != nil {
		return SCIMUserQueryResult{}, false, err
	}
	builder := &scimSQLBuilder{}
	where, args, ok := compileSCIMFilter(query.Filter, builder.userLeaf)
	if !ok {
		return SCIMUserQueryResult{}, false, nil
	}
	orderBy, ok := builder.userOrderBy(query.SortBy, query.SortOrder)
	if !ok {
		return SCIMUserQueryResult{}, false, nil
	}
	base := func() (*gorm.DB, error) {
		s, err := r.store.Query(ctx, spec)
		if err != nil {
			return nil, err
		}
		s = s.Model(&domain.User{})
		if builder.needsUserExt {
			s = s.Joins(scimUserExtJoin)
		}
		if where != "" {
			s = s.Where(where, args...)
		}
		return s, nil
	}
	countQuery, err := base()
	if err != nil {
		return SCIMUserQueryResult{}, false, err
	}
	var total int64
	if err := countQuery.Count(&total).Error; err != nil {
		return SCIMUserQueryResult{}, false, err
	}
	pageQuery, err := base()
	if err != nil {
		return SCIMUserQueryResult{}, false, err
	}
	offset, limit := normalizeSCIMPage(query.Offset, query.Limit)
	var users []domain.User
	if err := pageQuery.Select("users.*").Order(orderBy).Offset(offset).Limit(limit).Find(&users).Error; err != nil {
		return SCIMUserQueryResult{}, false, err
	}
	return SCIMUserQueryResult{Users: users, Total: int(total)}, true, nil
}

// QuerySCIMGroups 将 SCIM Group 的过滤、排序、分页与总数下推到 scim_groups。
func (r *GormSCIMGroupRepository) QuerySCIMGroups(ctx context.Context, query SCIMListQuery) (SCIMGroupQueryResult, bool, error) {
	spec, err := db.TenantOf(ctx, "scim_groups")
	if err != nil {
		return SCIMGroupQueryResult{}, false, err
	}
	builder := &scimSQLBuilder{}
	where, args, ok := compileSCIMFilter(query.Filter, builder.groupLeaf)
	if !ok {
		return SCIMGroupQueryResult{}, false, nil
	}
	orderBy, ok := builder.groupOrderBy(query.SortBy, query.SortOrder)
	if !ok {
		return SCIMGroupQueryResult{}, false, nil
	}
	base := func() (*gorm.DB, error) {
		s, err := r.store.Query(ctx, spec)
		if err != nil {
			return nil, err
		}
		s = s.Model(&domain.SCIMGroup{})
		if where != "" {
			s = s.Where(where, args...)
		}
		return s, nil
	}
	countQuery, err := base()
	if err != nil {
		return SCIMGroupQueryResult{}, false, err
	}
	var total int64
	if err := countQuery.Count(&total).Error; err != nil {
		return SCIMGroupQueryResult{}, false, err
	}
	pageQuery, err := base()
	if err != nil {
		return SCIMGroupQueryResult{}, false, err
	}
	offset, limit := normalizeSCIMPage(query.Offset, query.Limit)
	var groups []domain.SCIMGroup
	if err := pageQuery.Select("scim_groups.*").Order(orderBy).Offset(offset).Limit(limit).Find(&groups).Error; err != nil {
		return SCIMGroupQueryResult{}, false, err
	}
	return SCIMGroupQueryResult{Groups: groups, Total: int(total)}, true, nil
}

func normalizeSCIMPage(offset, limit int) (int, int) {
	if offset < 0 {
		offset = 0
	}
	if limit < 1 {
		limit = 1
	}
	return offset, limit
}

type scimSQLBuilder struct {
	needsUserExt bool
}

// scimLeafCompiler 是绑定到 builder 的叶子编译器：方法值共享同一 builder，
// 从而在递归过程中累积 externalId join 等查询计划副作用。
type scimLeafCompiler func(*SCIMFilter) (string, []any, bool)

func compileSCIMFilter(node *SCIMFilter, leaf scimLeafCompiler) (string, []any, bool) {
	if node == nil {
		return "", nil, true
	}
	if node.Logic != "" {
		switch strings.ToLower(node.Logic) {
		case "not":
			if node.Left == nil {
				return "", nil, false
			}
			inner, args, ok := compileSCIMFilter(node.Left, leaf)
			if !ok {
				return "", nil, false
			}
			return "(NOT " + inner + ")", args, true
		case "and", "or":
			if node.Left == nil || node.Right == nil {
				return "", nil, false
			}
			left, leftArgs, ok := compileSCIMFilter(node.Left, leaf)
			if !ok {
				return "", nil, false
			}
			right, rightArgs, ok := compileSCIMFilter(node.Right, leaf)
			if !ok {
				return "", nil, false
			}
			op := "AND"
			if strings.ToLower(node.Logic) == "or" {
				op = "OR"
			}
			args := append(leftArgs, rightArgs...)
			return "(" + left + " " + op + " " + right + ")", args, true
		default:
			return "", nil, false
		}
	}
	if node.Attr == "" || node.Op == "" {
		return "", nil, false
	}
	return leaf(node)
}

func (b *scimSQLBuilder) userLeaf(f *SCIMFilter) (string, []any, bool) {
	op := strings.ToLower(f.Op)
	switch f.Attr {
	case "id":
		return scimTextCondition("users.id", op, f.Value)
	case "username":
		return scimTextCondition("users.username", op, f.Value)
	case "displayname":
		return scimTextCondition("users.display_name", op, f.Value)
	case "profileurl":
		return scimTextCondition("users.avatar_url", op, f.Value)
	case "title":
		return scimTextCondition("users.title", op, f.Value)
	case "usertype":
		return scimTextCondition("users.user_type", op, f.Value)
	case "preferredlanguage":
		return scimTextCondition("users.preferred_language", op, f.Value)
	case "locale":
		return scimTextCondition("users.locale", op, f.Value)
	case "timezone":
		return scimTextCondition("users.timezone", op, f.Value)
	case "emails.value":
		return scimTextCondition("users.email", op, f.Value)
	case "phonenumbers.value":
		return scimTextCondition("users.phone", op, f.Value)
	case "externalid":
		b.needsUserExt = true
		return scimTextCondition("COALESCE(e.external_id, '')", op, f.Value)
	case "active":
		return scimTextCondition("(CASE WHEN users.status = 'active' THEN 'true' ELSE 'false' END)", op, f.Value)
	case "groups.value":
		return scimExistsCondition(
			scimGroupByUser,
			"m.member_id = users.id AND m.tenant_id = users.tenant_id AND m.member_type = 'User' AND g.deleted_at IS NULL AND g.id <> ''",
			"g.id", op, f.Value,
		)
	case "groups.display":
		return scimExistsCondition(
			scimGroupByUser,
			"m.member_id = users.id AND m.tenant_id = users.tenant_id AND m.member_type = 'User' AND g.deleted_at IS NULL AND g.display_name IS NOT NULL AND g.display_name <> ''",
			"g.display_name", op, f.Value,
		)
	default:
		return "", nil, false
	}
}

func (b *scimSQLBuilder) groupLeaf(f *SCIMFilter) (string, []any, bool) {
	op := strings.ToLower(f.Op)
	switch f.Attr {
	case "id":
		return scimTextCondition("scim_groups.id", op, f.Value)
	case "externalid":
		return scimTextCondition("COALESCE(scim_groups.external_id, '')", op, f.Value)
	case "displayname":
		return scimTextCondition("scim_groups.display_name", op, f.Value)
	case "members.value":
		return scimExistsCondition(
			"scim_group_members m",
			"m.group_id = scim_groups.id AND m.tenant_id = scim_groups.tenant_id AND m.member_id <> ''",
			"m.member_id", op, f.Value,
		)
	case "members.type":
		return scimExistsCondition(
			"scim_group_members m",
			"m.group_id = scim_groups.id AND m.tenant_id = scim_groups.tenant_id AND m.member_type <> ''",
			"m.member_type", op, f.Value,
		)
	case "members.display":
		expr := scimGroupMemberDisplayExpr
		return scimExistsCondition(
			"scim_group_members m",
			"m.group_id = scim_groups.id AND m.tenant_id = scim_groups.tenant_id AND ("+expr+") <> ''",
			expr, op, f.Value,
		)
	default:
		return "", nil, false
	}
}

const scimGroupMemberDisplayExpr = "COALESCE(CASE WHEN m.member_type = 'User' THEN (SELECT u.display_name FROM users u WHERE u.id = m.member_id AND u.tenant_id = m.tenant_id AND u.deleted_at IS NULL LIMIT 1) WHEN m.member_type = 'Group' THEN (SELECT g2.display_name FROM scim_groups g2 WHERE g2.id = m.member_id AND g2.tenant_id = m.tenant_id AND g2.deleted_at IS NULL LIMIT 1) ELSE '' END, '')"

// scimTextCondition 复刻内存过滤器的语义：空值不进入候选集合，比较大小写不敏感。
func scimTextCondition(expr, op, value string) (string, []any, bool) {
	nonEmpty := "(" + expr + " IS NOT NULL AND " + expr + " <> '')"
	switch op {
	case "pr":
		return nonEmpty, nil, true
	case "eq":
		if value == "" {
			return "1 = 0", nil, true
		}
		return "(" + nonEmpty + " AND LOWER(" + expr + ") = ?)", []any{strings.ToLower(value)}, true
	case "ne":
		if value == "" {
			return "1 = 1", nil, true
		}
		return "(NOT " + nonEmpty + " OR LOWER(" + expr + ") <> ?)", []any{strings.ToLower(value)}, true
	case "co", "sw", "ew":
		if value == "" {
			return nonEmpty, nil, true
		}
		return "(" + nonEmpty + " AND LOWER(" + expr + ") LIKE ? ESCAPE '\\')", []any{scimLikePattern(op, value)}, true
	default:
		return "", nil, false
	}
}

// scimExistsCondition 处理多值属性：ne 表示没有任何候选值等于目标值。
func scimExistsCondition(from, baseWhere, expr, op, value string) (string, []any, bool) {
	exists := func(condition string) string {
		where := baseWhere
		if condition != "" {
			where += " AND " + condition
		}
		return "EXISTS (SELECT 1 FROM " + from + " WHERE " + where + ")"
	}
	notExists := func(condition string) string {
		where := baseWhere
		if condition != "" {
			where += " AND " + condition
		}
		return "NOT EXISTS (SELECT 1 FROM " + from + " WHERE " + where + ")"
	}
	switch op {
	case "pr":
		return exists(""), nil, true
	case "eq":
		if value == "" {
			return "1 = 0", nil, true
		}
		return exists("LOWER(" + expr + ") = ?"), []any{strings.ToLower(value)}, true
	case "ne":
		if value == "" {
			return "1 = 1", nil, true
		}
		return notExists("LOWER(" + expr + ") = ?"), []any{strings.ToLower(value)}, true
	case "co", "sw", "ew":
		if value == "" {
			return exists(""), nil, true
		}
		pattern := scimLikePattern(op, value)
		return exists("LOWER(" + expr + ") LIKE ? ESCAPE '\\'"), []any{pattern}, true
	default:
		return "", nil, false
	}
}

func scimLikePattern(op, value string) string {
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(value))
	switch op {
	case "co":
		return "%" + escaped + "%"
	case "sw":
		return escaped + "%"
	default:
		return "%" + escaped
	}
}

func (b *scimSQLBuilder) userOrderBy(sortBy, sortOrder string) (string, bool) {
	key := strings.ToLower(strings.TrimSpace(sortBy))
	order := strings.ToLower(strings.TrimSpace(sortOrder))
	if key == "" {
		return "users.created_at DESC, users.id DESC", true
	}
	if order == "" {
		order = "asc"
	}
	if order != "asc" && order != "desc" {
		return "", false
	}
	var expr string
	switch key {
	case "id":
		expr = "users.id"
	case "externalid":
		b.needsUserExt = true
		expr = "COALESCE(e.external_id, '')"
	case "username":
		expr = "users.username"
	case "displayname":
		expr = "users.display_name"
	case "profileurl":
		expr = "users.avatar_url"
	case "title":
		expr = "users.title"
	case "usertype":
		expr = "users.user_type"
	case "preferredlanguage":
		expr = "users.preferred_language"
	case "locale":
		expr = "users.locale"
	case "timezone":
		expr = "users.timezone"
	case "active":
		expr = "(CASE WHEN users.status = 'active' THEN 'true' ELSE 'false' END)"
	case "emails.value":
		expr = "users.email"
	case "phonenumbers.value":
		expr = "users.phone"
	case "name.formatted":
		expr = "users.display_name"
	case "groups.value":
		expr = "(SELECT g.id FROM " + scimGroupByUser + " WHERE m.member_id = users.id AND m.tenant_id = users.tenant_id AND m.member_type = 'User' AND g.deleted_at IS NULL ORDER BY g.id LIMIT 1)"
	case "nickname", "name.middlename", "members.value":
		// 这些属性在 User 资源上恒为空；排序退化为 id 的稳定顺序。
		expr = "''"
	default:
		return "", false
	}
	dir := "ASC"
	if order == "desc" {
		dir = "DESC"
	}
	return "LOWER(COALESCE(" + expr + ", '')) " + dir + ", users.id " + dir, true
}

func (b *scimSQLBuilder) groupOrderBy(sortBy, sortOrder string) (string, bool) {
	key := strings.ToLower(strings.TrimSpace(sortBy))
	order := strings.ToLower(strings.TrimSpace(sortOrder))
	if key == "" {
		return "scim_groups.created_at DESC, scim_groups.id DESC", true
	}
	if order == "" {
		order = "asc"
	}
	if order != "asc" && order != "desc" {
		return "", false
	}
	var expr string
	switch key {
	case "id":
		expr = "scim_groups.id"
	case "externalid":
		expr = "COALESCE(scim_groups.external_id, '')"
	case "displayname":
		expr = "scim_groups.display_name"
	case "members.value":
		expr = "(SELECT m.member_id FROM scim_group_members m WHERE m.group_id = scim_groups.id AND m.tenant_id = scim_groups.tenant_id ORDER BY m.member_type, m.member_id LIMIT 1)"
	case "username", "nickname", "name.middlename", "name.formatted", "name.familyname", "name.givenname",
		"profileurl", "title", "usertype", "preferredlanguage", "locale", "timezone",
		"emails.value", "phonenumbers.value", "groups.value":
		// Group 资源没有这些属性，排序键恒为空。
		expr = "''"
	default:
		return "", false
	}
	dir := "ASC"
	if order == "desc" {
		dir = "DESC"
	}
	return "LOWER(COALESCE(" + expr + ", '')) " + dir + ", scim_groups.id " + dir, true
}

var _ SCIMUserQueryer = (*GormUserRepository)(nil)
var _ SCIMGroupQueryer = (*GormSCIMGroupRepository)(nil)
