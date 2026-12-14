package groupgrant

import (
	"context"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/rbac"
)

// Reader 是 groupgrant 的存储 adapter：只读当前有效的组绑定与组成员，
// 交给 Expander 产出标准绑定。所有查询都走 db.Query 的租户 seam。
type Reader struct {
	store  *db.Store
	expand Expander
}

func NewReader(store *db.Store) *Reader {
	return &Reader{store: store}
}

type bindingRow struct {
	ID        string
	TenantID  string
	GroupID   string
	RoleID    string
	RoleCode  string
	ExpiresAt *time.Time
}

// Load 返回指定租户的组来源绑定。声明租户与 ctx 不一致时 fail-closed；
// 角色/组任一被软删或不属于该租户时，该绑定不参与授权。
func (r *Reader) Load(ctx context.Context, tenantID string) ([]rbac.RoleBinding, error) {
	return r.load(ctx, tenantID, "", "")
}

// LoadForSubject 只返回指定 subject 从组继承的绑定，用于单次数据范围解析。
func (r *Reader) LoadForSubject(ctx context.Context, tenantID, subject string) ([]rbac.RoleBinding, error) {
	if subject == "" {
		return nil, response.NewAPIError(response.CodeValidation, "subject is required", nil)
	}
	return r.load(ctx, tenantID, "", subject)
}

// LoadForGroup 是管理端的有效授权查询：结果与授权快照走同一个展开逻辑，
// 只限定到指定组，避免另写一套「看起来像」的权限推导。
func (r *Reader) LoadForGroup(ctx context.Context, tenantID, groupID string) ([]rbac.RoleBinding, error) {
	if groupID == "" {
		return nil, response.NewAPIError(response.CodeValidation, "group_id is required", nil)
	}
	return r.load(ctx, tenantID, groupID, "")
}

func (r *Reader) load(ctx context.Context, tenantID, groupID, subject string) ([]rbac.RoleBinding, error) {
	if r == nil || r.store == nil || tenantID == "" {
		return nil, db.ErrTenantContextMissing
	}
	fromCtx, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	if fromCtx != tenantID {
		return nil, db.ErrTenantMismatch
	}
	now := time.Now().UTC()

	spec, err := db.TenantOf(ctx, "group_role_bindings")
	if err != nil {
		return nil, err
	}
	scoped, err := r.store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	var rows []bindingRow
	query := scoped.Table("group_role_bindings").
		Select("group_role_bindings.id, group_role_bindings.tenant_id, group_role_bindings.group_id, group_role_bindings.role_id, roles.code AS role_code, group_role_bindings.expires_at").
		Joins("JOIN roles ON roles.id = group_role_bindings.role_id AND roles.tenant_id = group_role_bindings.tenant_id AND roles.deleted_at IS NULL").
		Joins("JOIN scim_groups ON scim_groups.id = group_role_bindings.group_id AND scim_groups.tenant_id = group_role_bindings.tenant_id AND scim_groups.deleted_at IS NULL").
		Where("group_role_bindings.revoked_at IS NULL AND (group_role_bindings.expires_at IS NULL OR group_role_bindings.expires_at > ?)", now).
		Where("COALESCE(group_role_bindings.org_id, '') = '' AND group_role_bindings.inherit = ?", false)
	if groupID != "" {
		query = query.Where("group_role_bindings.group_id = ?", groupID)
	}
	if subject != "" {
		query = query.Where("EXISTS (SELECT 1 FROM scim_group_members m WHERE m.tenant_id = group_role_bindings.tenant_id AND m.group_id = group_role_bindings.group_id AND m.member_type = ? AND m.member_id = ?)", "User", subject)
	}
	err = query.Find(&rows).Error
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return []rbac.RoleBinding{}, nil
	}

	memberQuery, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var members []Member
	memberQ := memberQuery.Table("scim_group_members").
		Select("tenant_id, group_id, member_id, member_type").
		Where("member_type = ?", "User")
	if subject != "" {
		memberQ = memberQ.Where("member_id = ?", subject)
	}
	if err := memberQ.Find(&members).Error; err != nil {
		return nil, err
	}
	activeUsers := []string{}
	if len(members) > 0 {
		userIDs := make([]string, 0, len(members))
		for _, member := range members {
			userIDs = append(userIDs, member.MemberID)
		}
		userQuery, err := db.QueryTenant(ctx, r.store)
		if err != nil {
			return nil, err
		}
		if err := userQuery.Model(&domain.User{}).
			Where("id IN ? AND status = ? AND deleted_at IS NULL", userIDs, domain.AccountActive).
			Pluck("id", &activeUsers).Error; err != nil {
			return nil, err
		}
	}
	bindings := make([]Binding, 0, len(rows))
	for _, row := range rows {
		bindings = append(bindings, Binding{
			TenantID: row.TenantID, GroupID: row.GroupID, RoleCode: row.RoleCode, ExpiresAt: row.ExpiresAt,
		})
	}
	return r.expand.Expand(ctx, tenantID, NewGraph(members, activeUsers), bindings, subject)
}

var _ interface {
	Load(context.Context, string) ([]rbac.RoleBinding, error)
	LoadForGroup(context.Context, string, string) ([]rbac.RoleBinding, error)
	LoadForSubject(context.Context, string, string) ([]rbac.RoleBinding, error)
} = (*Reader)(nil)
