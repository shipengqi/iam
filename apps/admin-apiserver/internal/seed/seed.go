// Package seed 提供启动期的幂等数据引导（superadmin / 租户 / 组织 / 角色 / 权限）。
//
// 设计边界：
//   - 显式开关：只有设置 IAM_SEED_FILE 才运行；未设置时启动行为完全不变。
//   - 幂等：所有实体按业务键（code / (tenant_id,code)）查存在即跳过，绝不覆盖
//     已有数据——重启不会重置管理员密码，也不会回滚用户后续的策略修改。
//   - 系统级操作：种子可跨租户写，统一走 db.System("seed") 显式豁免并留审计原因。
//   - 单事务：任一步失败整体回滚，避免"租户建了、角色没建"的半成品状态。
//   - 密码：password_bcrypt 优先（生产用）；password 仅开发用，日志显式警告。
package seed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/terms"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// File 是 seed JSON 文件的根结构；所有列表均可省略。
type File struct {
	Tenants     []Tenant     `json:"tenants"`
	Orgs        []Org        `json:"orgs"`
	Roles       []Role       `json:"roles"`
	Users       []User       `json:"users"`
	Memberships []Membership `json:"memberships"`
	Permissions []Permission `json:"permissions"`
	// RoleBindings 引用 code 而非 DB ID，便于人工编写。
	RoleBindings []RoleBinding `json:"role_bindings"`
	// RolePermissions 引用 role code + permission code。
	RolePermissions []RolePermission `json:"role_permissions"`
	// Apps 注册的 OIDC 客户端（如 console-web），启动后可用授权码流程登录。
	Apps []App `json:"apps"`
	// TermsVersions 是租户级条款/隐私版本。仅发布，不覆盖历史版本。
	TermsVersions []TermsVersion `json:"terms_versions"`
}

// TermsVersion 是 seed 中的已发布条款版本。content_hash 由本模块计算，
// 不接受 seed 文件自报哈希，避免发布内容与指纹不一致。
type TermsVersion struct {
	Tenant      string `json:"tenant"`
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Version     string `json:"version"`
	Content     string `json:"content"`
	EffectiveAt string `json:"effective_at"`
}

// App 是 OIDC 客户端种子：redirect_uris 必须与客户端实际回调地址一致，
// 否则 authorize 端点会拒绝（防授权码劫持）。
type App struct {
	Scopes                 []string `json:"scopes"`
	ResourceAudiences      []string `json:"resource_audiences"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
	Tenant                 string   `json:"tenant"`
	ID                     string   `json:"id"`
	ClientID               string   `json:"client_id"`
	Name                   string   `json:"name"`
	RedirectURIs           []string `json:"redirect_uris"`
	GrantTypes             []string `json:"grant_types"`
	// IsBuiltin 只允许由受控 seed 设置；管理端注册接口不接受该字段。
	IsBuiltin bool `json:"is_builtin"`
}

type Tenant struct {
	ID       string `json:"id"`
	Code     string `json:"code"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Region   string `json:"region"`
	Password string `json:"password_bcrypt"`
}

type Org struct {
	Tenant string `json:"tenant"`
	ID     string `json:"id"`
	Code   string `json:"code"`
	Name   string `json:"name"`
	Parent string `json:"parent"`
	Path   string `json:"path"`
	Status string `json:"status"`
}

type Role struct {
	ScopeType   string `json:"scope_type"`
	Tenant      string `json:"tenant"`
	ID          string `json:"id"`
	Code        string `json:"code"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Parent      string `json:"parent"`
}

type User struct {
	Tenant         string `json:"tenant"`
	ID             string `json:"id"`
	Username       string `json:"username"`
	Email          string `json:"email"`
	DisplayName    string `json:"display_name"`
	Password       string `json:"password"`
	PasswordBcrypt string `json:"password_bcrypt"`
	Status         string `json:"status"`
}

type Permission struct {
	Tenant      string `json:"tenant"`
	ID          string `json:"id"`
	Code        string `json:"code"`
	Resource    string `json:"resource"`
	Action      string `json:"action"`
	Description string `json:"description"`
}

// Membership explicitly assigns a seeded user to an organization. Seed never
// reactivates or rejoins an existing membership lifecycle on subsequent runs.
type Membership struct {
	Tenant string `json:"tenant"`
	ID     string `json:"id"`
	User   string `json:"user"`
	Org    string `json:"org"`
}

type RoleBinding struct {
	Tenant  string `json:"tenant"`
	Org     string `json:"org"`
	User    string `json:"user"`
	Role    string `json:"role"`
	Inherit bool   `json:"inherit"`
}

type RolePermission struct {
	Tenant     string `json:"tenant"`
	Role       string `json:"role"`
	Permission string `json:"permission"`
}

// LoadFromFile 读取并校验 seed 文件；不存在或格式错误时返回错误（启动失败，不静默跳过）。
func LoadFromFile(path string) (*File, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read seed file: %w", err)
	}
	var f File
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("parse seed file: %w", err)
	}
	if err := f.validate(); err != nil {
		return nil, err
	}
	return &f, nil
}

func (f *File) validate() error {
	for i, t := range f.Tenants {
		if t.Code == "" || t.Name == "" {
			return fmt.Errorf("tenants[%d]: code and name are required", i)
		}
	}
	for i, o := range f.Orgs {
		if o.Tenant == "" || o.Code == "" || o.Name == "" {
			return fmt.Errorf("orgs[%d]: tenant, code and name are required", i)
		}
	}
	for i, r := range f.Roles {
		if r.Tenant == "" || r.Code == "" {
			return fmt.Errorf("roles[%d]: tenant and code are required", i)
		}
	}
	for i, u := range f.Users {
		if u.Tenant == "" || u.Username == "" {
			return fmt.Errorf("users[%d]: tenant and username are required", i)
		}
		if u.Password == "" && u.PasswordBcrypt == "" {
			return fmt.Errorf("users[%d]: password_bcrypt (or password for dev) is required", i)
		}
		if u.PasswordBcrypt != "" && !passwordhash.IsValid(u.PasswordBcrypt) {
			return fmt.Errorf("users[%d]: password_bcrypt is not a supported password hash", i)
		}
	}
	for i, p := range f.Permissions {
		if p.Tenant == "" || p.Code == "" || p.Resource == "" || p.Action == "" {
			return fmt.Errorf("permissions[%d]: tenant, code, resource and action are required", i)
		}
	}
	for i, b := range f.RoleBindings {
		if b.Tenant == "" || b.User == "" || b.Role == "" {
			return fmt.Errorf("role_bindings[%d]: tenant, user and role are required", i)
		}
	}
	for i, m := range f.Memberships {
		if m.Tenant == "" || m.User == "" || m.Org == "" {
			return fmt.Errorf("memberships[%d]: tenant, user and org are required", i)
		}
	}
	for i, p := range f.RolePermissions {
		if p.Tenant == "" || p.Role == "" || p.Permission == "" {
			return fmt.Errorf("role_permissions[%d]: tenant, role and permission are required", i)
		}
	}
	for i, v := range f.TermsVersions {
		if v.Tenant == "" || v.Kind == "" || v.Version == "" || v.Content == "" || v.EffectiveAt == "" {
			return fmt.Errorf("terms_versions[%d]: tenant, kind, version, content and effective_at are required", i)
		}
		if _, err := time.Parse(time.RFC3339, v.EffectiveAt); err != nil {
			return fmt.Errorf("terms_versions[%d]: effective_at must be RFC3339: %w", i, err)
		}
	}
	return nil
}

// Apply 在单事务内幂等应用 seed。返回实际新建的各实体数量。
type Result struct {
	Tenants, Orgs, Roles, Users, Memberships, Permissions, RoleBindings, RolePermissions, Apps, TermsVersions int
}

func Apply(ctx context.Context, store *db.Store, f *File) (Result, error) {
	var out Result
	if f == nil {
		return out, fmt.Errorf("seed file is nil")
	}
	sysCtx := domain.WithSystemCall(ctx)
	err := store.Transaction(sysCtx, func(tx *gorm.DB) error {
		now := time.Now().UTC()
		tenantIDs := map[string]string{} // code -> id
		newTenants := map[string]bool{}
		changedTenants := map[string]bool{}
		for _, t := range f.Tenants {
			// 先查业务键：已存在时用库里真实 ID 填映射（省略 id 时首次生成的是随机
			// UUID，重启再生成一个新的会污染映射，导致下游 org/role/binding 探测
			// 到不存在的 tenant_id 而插入孤儿行）。只有新建才用 seed 指定或新 UUID。
			var existing domain.Tenant
			err := tx.WithContext(sysCtx).Where("code = ?", t.Code).First(&existing).Error
			switch {
			case err == nil:
				if existing.Kind == domain.TenantPlatform {
					return fmt.Errorf("business seed cannot modify the platform identity domain")
				}
				tenantIDs[t.Code] = existing.ID
				continue
			case !errors.Is(err, gorm.ErrRecordNotFound):
				return fmt.Errorf("probe tenant %s: %w", t.Code, err)
			}
			id := t.ID
			if id == "" {
				id = uuid.NewString()
			}
			tenantIDs[t.Code] = id
			auth, pw, login, err := domain.DefaultTenantConfig().ToJSON()
			if err != nil {
				return fmt.Errorf("tenant config %s: %w", t.Code, err)
			}
			status := t.Status
			if status == "" {
				status = "active"
			}
			region := t.Region // 空串表示不指定，地域准入按租户配置判定
			row := domain.Tenant{
				ID: id, Code: t.Code, Name: t.Name, Status: status, Region: region,
				StorageMode: "shared", AuthPolicy: auth, PasswordPolicy: pw, LoginPolicy: login,
				PolicyVersion: 1, CreatedAt: now, UpdatedAt: now,
			}
			if err := tx.WithContext(sysCtx).Create(&row).Error; err != nil {
				return fmt.Errorf("create tenant %s: %w", t.Code, err)
			}
			out.Tenants++
			newTenants[id] = true
		}
		// 后续实体按 file 中的 code 解析 tenant ID；未在 seeds 中声明的租户按 code 查库。
		resolveTenant := func(code string) (string, error) {
			if id, ok := tenantIDs[code]; ok {
				return id, nil
			}
			var t domain.Tenant
			if err := tx.WithContext(sysCtx).Where("code = ?", code).First(&t).Error; err != nil {
				return "", fmt.Errorf("tenant %q not found: %w", code, err)
			}
			tenantIDs[code] = t.ID
			return t.ID, nil
		}

		orgIDs := map[string]string{} // "tenant:code" -> id
		for _, o := range f.Orgs {
			tid, err := resolveTenant(o.Tenant)
			if err != nil {
				return err
			}
			key := tid + ":" + o.Code
			// 已存在则取库里真实 ID 填映射，不用本次随机 UUID 覆盖（幂等关键）。
			var existing domain.Org
			err = tx.WithContext(sysCtx).Where("tenant_id = ? AND code = ?", tid, o.Code).First(&existing).Error
			switch {
			case err == nil:
				orgIDs[key] = existing.ID
				continue
			case !errors.Is(err, gorm.ErrRecordNotFound):
				return fmt.Errorf("probe org %s: %w", o.Code, err)
			}
			id := o.ID
			if id == "" {
				id = uuid.NewString()
			}
			orgIDs[key] = id
			parentID, path := "", "/"+id
			if o.Parent != "" {
				pid, ok := orgIDs[tid+":"+o.Parent]
				if !ok {
					return fmt.Errorf("org %q parent %q not seeded earlier", o.Code, o.Parent)
				}
				parentID = pid
				path = "/" + pid + "/" + id
			}
			if o.Path != "" {
				path = o.Path
			}
			status := o.Status
			if status == "" {
				status = "active"
			}
			row := domain.Org{
				ID: id, TenantID: tid, ParentID: parentID, Path: path,
				Code: o.Code, Name: o.Name, Status: status,
				CreatedAt: now, UpdatedAt: now,
			}
			if err := tx.WithContext(sysCtx).Create(&row).Error; err != nil {
				return fmt.Errorf("create org %s: %w", o.Code, err)
			}
			out.Orgs++
			changedTenants[tid] = true
		}

		roleIDs := map[string]string{} // "tenant:code" -> id
		for _, r := range f.Roles {
			tid, err := resolveTenant(r.Tenant)
			if err != nil {
				return err
			}
			key := tid + ":" + r.Code
			// 已存在则取库里真实 ID 填映射，不用本次随机 UUID 覆盖（幂等关键）。
			var existing domain.Role
			err = tx.WithContext(sysCtx).Where("tenant_id = ? AND code = ?", tid, r.Code).First(&existing).Error
			switch {
			case err == nil:
				roleIDs[key] = existing.ID
				continue
			case !errors.Is(err, gorm.ErrRecordNotFound):
				return fmt.Errorf("probe role %s: %w", r.Code, err)
			}
			id := r.ID
			if id == "" {
				id = uuid.NewString()
			}
			roleIDs[key] = id
			parentID := ""
			if r.Parent != "" {
				pid, ok := roleIDs[tid+":"+r.Parent]
				if !ok {
					return fmt.Errorf("role %q parent %q not seeded earlier", r.Code, r.Parent)
				}
				parentID = pid
			}
			name := r.Name
			if name == "" {
				name = r.Code
			}
			row := domain.Role{
				ID: id, TenantID: tid, Code: r.Code, Name: name,
				Description: r.Description, ParentID: parentID, ScopeType: seedRoleScope(f, r),
				CreatedAt: now, UpdatedAt: now,
			}
			if err := tx.WithContext(sysCtx).Create(&row).Error; err != nil {
				return fmt.Errorf("create role %s: %w", r.Code, err)
			}
			out.Roles++
			changedTenants[tid] = true
		}

		for _, u := range f.Users {
			tid, err := resolveTenant(u.Tenant)
			if err != nil {
				return err
			}
			var count int64
			if err := tx.WithContext(sysCtx).Model(&domain.User{}).Where("tenant_id = ? AND username = ?", tid, u.Username).Count(&count).Error; err != nil {
				return fmt.Errorf("probe user %s: %w", u.Username, err)
			}
			if count > 0 {
				continue
			}
			hash := u.PasswordBcrypt
			if hash == "" {
				slog.Warn("seed: plaintext password in use (dev only)", "user", u.Username)
				raw, err := passwordhash.Default().Hash(u.Password)
				if err != nil {
					return fmt.Errorf("hash password for %s: %w", u.Username, err)
				}
				hash = raw
			}
			status := u.Status
			if status == "" {
				status = "active"
			}
			id := u.ID
			if id == "" {
				id = uuid.NewString()
			}
			name := u.DisplayName
			if name == "" {
				name = u.Username
			}
			row := domain.User{
				ID: id, TenantID: tid, Username: u.Username, Email: u.Email,
				DisplayName: name, PasswordHash: hash, Status: status,
				CreatedAt: now, UpdatedAt: now,
			}
			if err := tx.WithContext(sysCtx).Create(&row).Error; err != nil {
				return fmt.Errorf("create user %s: %w", u.Username, err)
			}
			out.Users++
			changedTenants[tid] = true
		}

		for _, m := range f.Memberships {
			tid, err := resolveTenant(m.Tenant)
			if err != nil {
				return err
			}
			orgID, ok := orgIDs[tid+":"+m.Org]
			if !ok {
				return fmt.Errorf("membership: org %q not seeded earlier", m.Org)
			}
			var uid string
			if err := tx.Model(&domain.User{}).Where("tenant_id = ? AND username = ?", tid, m.User).Select("id").First(&uid).Error; err != nil {
				return fmt.Errorf("membership: user %q not found: %w", m.User, err)
			}
			var existing int64
			if err := tx.Model(&domain.UserOrg{}).Where("tenant_id = ? AND user_id = ? AND org_id = ?", tid, uid, orgID).Count(&existing).Error; err != nil {
				return err
			}
			if existing > 0 {
				continue
			}
			id := m.ID
			if id == "" {
				id = uuid.NewString()
			}
			row := domain.UserOrg{ID: id, TenantID: tid, UserID: uid, OrgID: orgID, Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now}
			if err := tx.Create(&row).Error; err != nil {
				return fmt.Errorf("create membership: %w", err)
			}
			out.Memberships++
			changedTenants[tid] = true
		}

		permIDs := map[string]string{} // "tenant:code" -> id
		for _, p := range f.Permissions {
			tid, err := resolveTenant(p.Tenant)
			if err != nil {
				return err
			}
			key := tid + ":" + p.Code
			// 已存在则取库里真实 ID 填映射，不用本次随机 UUID 覆盖（幂等关键）。
			var existing domain.Permission
			err = tx.WithContext(sysCtx).Where("tenant_id = ? AND code = ?", tid, p.Code).First(&existing).Error
			switch {
			case err == nil:
				permIDs[key] = existing.ID
				continue
			case !errors.Is(err, gorm.ErrRecordNotFound):
				return fmt.Errorf("probe permission %s: %w", p.Code, err)
			}
			id := p.ID
			if id == "" {
				id = uuid.NewString()
			}
			permIDs[key] = id
			row := domain.Permission{
				ID: id, TenantID: tid, Code: p.Code, Resource: p.Resource,
				Action: p.Action, Description: p.Description, CreatedAt: now,
			}
			if err := tx.WithContext(sysCtx).Create(&row).Error; err != nil {
				return fmt.Errorf("create permission %s: %w", p.Code, err)
			}
			out.Permissions++
			changedTenants[tid] = true
		}

		for _, b := range f.RoleBindings {
			tid, err := resolveTenant(b.Tenant)
			if err != nil {
				return err
			}
			rid, ok := roleIDs[tid+":"+b.Role]
			if !ok {
				return fmt.Errorf("role binding: role %q not seeded earlier", b.Role)
			}
			var uid string
			if err := tx.WithContext(sysCtx).Model(&domain.User{}).
				Where("tenant_id = ? AND username = ?", tid, b.User).Select("id").First(&uid).Error; err != nil {
				return fmt.Errorf("role binding: user %q not found: %w", b.User, err)
			}
			orgID := ""
			if b.Org != "" {
				orgID, ok = orgIDs[tid+":"+b.Org]
				if !ok {
					return fmt.Errorf("role binding: org %q not seeded earlier", b.Org)
				}
			}
			var count int64
			if err := tx.WithContext(sysCtx).Model(&domain.RoleBinding{}).
				Where("tenant_id = ? AND user_id = ? AND role_id = ? AND org_id = ?", tid, uid, rid, orgID).Count(&count).Error; err != nil {
				return fmt.Errorf("probe role binding: %w", err)
			}
			if count > 0 {
				continue
			}
			row := domain.RoleBinding{
				ID: uuid.NewString(), TenantID: tid, OrgID: orgID,
				UserID: uid, RoleID: rid, Inherit: b.Inherit, CreatedAt: now,
			}
			var role domain.Role
			if err := tx.First(&role, "id = ? AND tenant_id = ?", rid, tid).Error; err != nil {
				return err
			}
			if role.ScopeType == domain.ScopeTenant && orgID == "" && !b.Inherit {
				row.SourceType = domain.BindingTenant
			} else if role.ScopeType == domain.ScopeOrganization && orgID != "" {
				var m domain.UserOrg
				if err := tx.Where("tenant_id = ? AND user_id = ? AND org_id = ? AND status = 'active' AND ended_at IS NULL", tid, uid, orgID).First(&m).Error; err != nil {
					return fmt.Errorf("seed organization grant requires an existing active member: %w", err)
				}
				row.SourceType = domain.BindingMembership
				row.MembershipID = &m.ID
			} else {
				return fmt.Errorf("seed role binding scope mismatch")
			}
			if err := tx.WithContext(sysCtx).Create(&row).Error; err != nil {
				return fmt.Errorf("create role binding: %w", err)
			}
			out.RoleBindings++
			changedTenants[tid] = true
		}

		for _, rp := range f.RolePermissions {
			tid, err := resolveTenant(rp.Tenant)
			if err != nil {
				return err
			}
			rid, ok := roleIDs[tid+":"+rp.Role]
			if !ok {
				return fmt.Errorf("role permission: role %q not seeded earlier", rp.Role)
			}
			pid, ok := permIDs[tid+":"+rp.Permission]
			if !ok {
				return fmt.Errorf("role permission: permission %q not seeded earlier", rp.Permission)
			}
			var count int64
			if err := tx.WithContext(sysCtx).Model(&struct {
				TenantID, RoleID, PermissionID string
			}{}).Table("role_permissions").
				Where("tenant_id = ? AND role_id = ? AND permission_id = ?", tid, rid, pid).Count(&count).Error; err != nil {
				return fmt.Errorf("probe role permission: %w", err)
			}
			if count > 0 {
				continue
			}
			if err := tx.WithContext(sysCtx).Exec(
				"INSERT INTO role_permissions (tenant_id, role_id, permission_id, created_at) VALUES (?, ?, ?, ?)",
				tid, rid, pid, now).Error; err != nil {
				return fmt.Errorf("create role permission: %w", err)
			}
			out.RolePermissions++
			changedTenants[tid] = true
		}

		// OIDC 客户端：按 (tenant_id, client_id) 幂等注册。console-web 作为 RP
		// 需要一个已注册的 client + redirect_uri 才能走授权码流程（P2-7）。
		for _, app := range f.Apps {
			tid, err := resolveTenant(app.Tenant)
			if err != nil {
				return err
			}
			if app.ClientID == "" {
				return fmt.Errorf("app client_id is required")
			}
			var count int64
			if err := tx.WithContext(sysCtx).Model(&domain.App{}).
				Where("tenant_id = ? AND client_id = ?", tid, app.ClientID).Count(&count).Error; err != nil {
				return fmt.Errorf("probe app %s: %w", app.ClientID, err)
			}
			if count > 0 {
				continue // 业务键存在即跳过，不覆盖已配置 client
			}
			if len(app.RedirectURIs) == 0 {
				return fmt.Errorf("app %q redirect_uris is required", app.ClientID)
			}
			redirects, err := json.Marshal(app.RedirectURIs)
			if err != nil {
				return err
			}
			grants := app.GrantTypes
			if len(grants) == 0 {
				grants = []string{"authorization_code", "refresh_token"}
			}
			grantJSON, err := json.Marshal(grants)
			if err != nil {
				return err
			}
			originJSON, err := json.Marshal([]string{})
			if err != nil {
				return err
			}
			id := app.ID
			if id == "" {
				id = uuid.NewString()
			}
			name := app.Name
			if name == "" {
				name = app.ClientID
			}
			row := domain.App{
				ID: id, TenantID: tid, ClientID: app.ClientID, Name: name,
				RedirectURIs: string(redirects), GrantTypes: string(grantJSON),
				AllowedOrigins: string(originJSON), Status: "active", Builtin: app.IsBuiltin,
				CreatedAt: now, UpdatedAt: now,
			}
			if len(app.Scopes) > 0 {
				value, err := json.Marshal(app.Scopes)
				if err != nil {
					return err
				}
				row.Scopes = string(value)
			}
			if len(app.ResourceAudiences) > 0 {
				value, err := json.Marshal(app.ResourceAudiences)
				if err != nil {
					return err
				}
				row.ResourceAudiences = string(value)
			}
			if len(app.PostLogoutRedirectURIs) > 0 {
				value, err := json.Marshal(app.PostLogoutRedirectURIs)
				if err != nil {
					return err
				}
				row.PostLogoutRedirectURIs = string(value)
			}
			// 与 GormAppRepository 一致：普通 app 的 ServiceAccountID 零值是
			// 空串，而唯一索引 uq_apps_service_account 把空串当成有效值，
			// 同租户第二个普通 app 会冲突。省略该列让 DB 写入 NULL。
			if err := tx.WithContext(sysCtx).Omit("service_account_id").Create(&row).Error; err != nil {
				return fmt.Errorf("create app %s: %w", app.ClientID, err)
			}
			out.Apps++
			changedTenants[tid] = true
		}

		// 条款版本：按 (tenant_id, kind, version) 幂等发布；历史版本不覆盖。
		for _, v := range f.TermsVersions {
			tid, err := resolveTenant(v.Tenant)
			if err != nil {
				return err
			}
			effectiveAt, err := time.Parse(time.RFC3339, v.EffectiveAt)
			if err != nil {
				return fmt.Errorf("terms version %s: %w", v.Version, err)
			}
			id := v.ID
			if id == "" {
				id = uuid.NewString()
			}
			row := domain.TermsVersion{
				ID: id, TenantID: tid, Kind: v.Kind, Version: v.Version,
				Content: v.Content, ContentHash: terms.ContentHash(v.Content),
				EffectiveAt: effectiveAt.UTC(), CreatedAt: now,
			}
			result := tx.WithContext(sysCtx).Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
			if result.Error != nil {
				return fmt.Errorf("create terms version %s: %w", v.Version, result.Error)
			}
			out.TermsVersions += int(result.RowsAffected)
			if result.RowsAffected > 0 {
				changedTenants[tid] = true
			}
		}
		// Existing auth instances compare the authoritative version on every
		// request. Commit new seed facts and their invalidation atomically.
		for tid := range changedTenants {
			if newTenants[tid] {
				continue
			}
			if err := tx.Model(&domain.Tenant{}).Where("id = ?", tid).Updates(map[string]any{
				"policy_version": gorm.Expr("policy_version + 1"), "updated_at": now,
			}).Error; err != nil {
				return fmt.Errorf("advance seed policy version: %w", err)
			}
		}
		return nil
	})
	return out, err
}

// Legacy seed scope needs positive evidence, with organization precedence.
func seedRoleScope(f *File, r Role) string {
	if r.ScopeType != "" {
		return r.ScopeType
	}
	tenantBinding := false
	for _, b := range f.RoleBindings {
		if b.Tenant == r.Tenant && b.Role == r.Code {
			if b.Org != "" {
				return domain.ScopeOrganization
			}
			tenantBinding = true
		}
	}
	if tenantBinding {
		return domain.ScopeTenant
	}
	return domain.ScopeOrganization
}
