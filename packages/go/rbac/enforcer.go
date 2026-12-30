// Package rbac 提供基于 Casbin 的权限引擎，支持租户隔离与组织维度角色绑定。
package rbac

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
	"github.com/iam-platform/iam/packages/go/domain"
)

// 默认 Casbin 模型：
//   - g, _ = _, _  支持角色继承（用户可拥有角色，角色可继承角色）
//   - 租户隔离通过 subject/object 前缀实现（如 t_1:u_123）
const defaultModel = `
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act, eft

[role_definition]
g = _, _

[policy_effect]
e = some(where (p_eft == allow)) && !some(where (p_eft == deny))

[matchers]
m = g(r.sub, p.sub) && keyMatch2(r.obj, p.obj) && (r.act == p.act || p.act == "*")
`

// RoleBinding 角色绑定（来自数据库）。
type RoleBinding struct {
	TenantID string
	Subject  string // 用户 ID 或 "role:xxx"
	Role     string // 角色名（与 Policy.Role 对应，通常为角色 code）
	OrgID    string // 可选：组织维度绑定
	// Inherit 表示组织绑定是否向下继承：为 true 时，绑定组织的所有后代组织均生效。
	// 为 false（零值）时仅在该组织本身生效。租户级绑定（OrgID 为空）不受此字段影响。
	Inherit   bool
	ExpiresAt *time.Time
}

// Policy 权限策略。Resource 是语义权限码（console:admin 归一为 Casbin 通配符），
// Code 保留原始权限码，供审计与后续策略语义使用。
type Policy struct {
	TenantID string
	Role     string
	Code     string
	Resource string // 支持 Casbin keyMatch2 通配符；console:admin -> *
	Action   string // create/read/update/delete 或 *
	Effect   string // allow（默认）或 deny；deny 优先
}

// RoleExclusion 是运行时职责分离规则，roleA/roleB 为角色 code 且已排序。
type RoleExclusion struct {
	TenantID string
	RoleA    string
	RoleB    string
}

// ResourceForPermissionCode 把权限码投影为策略 resource。
// console:admin 是租户控制台通配授权，按域常量识别，不靠调用方猜字符串。
func ResourceForPermissionCode(code string) string {
	if strings.TrimSpace(code) == domain.PermissionCodeConsoleAdmin {
		return "*"
	}
	return strings.TrimSpace(code)
}

// ActionForPermissionCode 让通配权限同时通配动作；普通权限沿用权限行声明的动作。
func ActionForPermissionCode(code, action string) string {
	if strings.TrimSpace(code) == domain.PermissionCodeConsoleAdmin {
		return "*"
	}
	return strings.ToLower(strings.TrimSpace(action))
}

// NormalizeEffect 把空/未知 effect 收敛为 allow；显式 deny 才产生拒绝规则。
// 读取历史数据用它保证旧行继续按 allow 解释；写路径必须走 ValidateEffect。
func NormalizeEffect(effect string) string {
	if strings.EqualFold(strings.TrimSpace(effect), "deny") {
		return "deny"
	}
	return "allow"
}

// ValidateEffect 校验写路径声明的效果值。未知值不能静默落成 allow，
// 否则管理员以为发布了 deny，实际得到的是放行规则。
func ValidateEffect(effect string) (string, error) {
	switch value := strings.ToLower(strings.TrimSpace(effect)); value {
	case "", "allow", "deny":
		return NormalizeEffect(value), nil
	default:
		return "", fmt.Errorf("rbac: invalid effect %q", effect)
	}
}

// PolicyFromPermission 是权限行到策略的唯一投影。
func PolicyFromPermission(tenantID, role, code, action, effect string) Policy {
	return Policy{
		TenantID: tenantID,
		Role:     role,
		Code:     code,
		Resource: ResourceForPermissionCode(code),
		Action:   ActionForPermissionCode(code, action),
		Effect:   NormalizeEffect(effect),
	}
}

// PolicyStore 策略加载接口（生产从 DB 加载，测试用内存）。
// OrgTreeStore / RoleHierarchyStore 是可选扩展：PolicyStore 同时实现它们时，
// 组织树继承与角色继承才会生效；未实现时退化为仅精确组织绑定。
type PolicyStore interface {
	LoadPolicies(ctx context.Context, tenantID string) ([]Policy, error)
	LoadRoleBindings(ctx context.Context, tenantID string) ([]RoleBinding, error)
}

// PolicyView contains all data and the actual version from one consistent view.
type PolicyView struct {
	Version       int64
	Policies      []Policy
	Bindings      []RoleBinding
	OrgPaths      map[string]string
	RoleHierarchy *RoleHierarchy
	ABACPolicies  []ABACPolicy
	Exclusions    []RoleExclusion
}

// AuthoritativePolicyStore is mandatory for persistent production stores.
// LoadVersion reads the primary; LoadSnapshot uses one repeatable-read view.
type AuthoritativePolicyStore interface {
	LoadVersion(context.Context, string) (int64, error)
	LoadSnapshot(context.Context, string) (PolicyView, error)
}

// OrgTreeStore 提供组织物化路径（形如 /rootID/childID/leafID）。
// rbac 只用路径判断祖先关系，不修改组织树；祖先包含判定统一走 domain.IsSelfOrDescendant。
type OrgTreeStore interface {
	LoadOrgPaths(ctx context.Context, tenantID string) (map[string]string, error)
}

// RoleHierarchyStore 提供已由 RoleHierarchy 校验的继承图。兼容性、祖先
// 遍历与环都由同一个模块判定，store 不再自行过滤。
type RoleHierarchyStore interface {
	LoadRoleHierarchy(ctx context.Context, tenantID string) (*RoleHierarchy, error)
}

// RoleExclusionStore 提供已规范化的互斥角色对；未实现时没有运行时 SoD 规则。
type RoleExclusionStore interface {
	LoadRoleExclusions(ctx context.Context, tenantID string) ([]RoleExclusion, error)
}

// tenantSnapshot 一个租户的策略快照；按组织作用域分别构建 Casbin 实例。
type tenantSnapshot struct {
	policies      []Policy
	bindings      []RoleBinding
	orgPaths      map[string]string
	roleHierarchy *RoleHierarchy
	abacPolicies  []compiledABACPolicy
	exclusions    []RoleExclusion
	loadedAt      time.Time
	version       int64
	validUntil    time.Time
	mu            sync.RWMutex
	enforcers     map[string]*casbin.Enforcer // key: 组织 ID，空串表示租户级作用域
	// lastUsed 是单调递增的访问序号（由 Enforcer.touch 写入），只用于淘汰
	// 最久未用的租户快照；命中快照是无锁高频路径，因此用原子写而不是 e.mu 写锁。
	lastUsed atomic.Int64
}

// maxTenantSnapshots 限制驻留租户快照数量。快照可按权威版本随时重建，
// 淘汰只影响下一次判定的加载成本，不影响判定结果。
const maxTenantSnapshots = 4096

// maxScopeEnforcers 限制单租户快照内按组织作用域缓存的 Casbin 实例数量。
// 组织作用域本身已按组织树归一（见 normalizeOrgScope），这里是对无组织树
// 适配器与脏调用方的硬上限，防止作用域缓存无限增长。
const maxScopeEnforcers = 1024

// usable 判断快照在给定权威版本、TTL 与绑定过期时间下是否仍然可用。
func (s *tenantSnapshot) usable(version int64, checkVersion bool, ttl time.Duration) bool {
	if s == nil {
		return false
	}
	if checkVersion && s.version != version {
		return false
	}
	if ttl > 0 && time.Since(s.loadedAt) >= ttl {
		return false
	}
	return s.validUntil.IsZero() || time.Now().Before(s.validUntil)
}

// normalizeOrgScope 把组织作用域归一到快照已知的组织 ID。
//
// 判定只关心「绑定是否落在该作用域或其祖先上」，而绑定能命中的组织必然
// 出现在 orgPaths 里；因此不存在的组织 ID 与租户级作用域得到完全相同的
// 绑定集合，直接归一为空串。不归一的话，调用方传任意字符串都会在
// enforcers 里留下一个完整 Casbin 实例，缓存大小由外部输入决定。
//
// 未提供组织树的适配器（orgPaths 为空）无法区分「未知组织」与「未建模
// 组织」，此时保持原值，仅依靠 maxScopeEnforcers 兜底。
func (s *tenantSnapshot) normalizeOrgScope(orgID string) string {
	if orgID == "" || len(s.orgPaths) == 0 {
		return orgID
	}
	if _, ok := s.orgPaths[orgID]; ok {
		return orgID
	}
	return ""
}

// trimEnforcersLocked 在作用域缓存达到上限时丢弃一半条目。Casbin 实例只是
// 加速结构，丢弃后按需重建，判定结果不变。
func (s *tenantSnapshot) trimEnforcersLocked() {
	if len(s.enforcers) < maxScopeEnforcers {
		return
	}
	for orgID := range s.enforcers {
		if len(s.enforcers) < maxScopeEnforcers/2 {
			return
		}
		delete(s.enforcers, orgID)
	}
}

// Enforcer 封装 Casbin，每个租户一个快照，每个租户+组织作用域一个实例。
type Enforcer struct {
	store PolicyStore
	ttl   time.Duration // 生产仍在每次判定前校验主库版本；TTL 仅控制重载
	mu    sync.RWMutex
	// loadLocks 是租户专属的加载锁，只在需要重载快照时进入。主库版本探测
	// 留在锁外，否则同一租户的判定会被串行化到 1/DB_RTT。锁的生命周期跟随
	// 在途加载（refs 归零即回收），任意 tenantID 都不会留下常驻条目。
	loadLocks loadLockSet
	snapshots map[string]*tenantSnapshot
	// seq 是单调访问序号，给租户快照的 LRU 淘汰提供严格顺序；用时间戳
	// 排序在同一时钟刻度内会并列，淘汰结果就不再是「最久未用」。
	seq atomic.Int64
}

// touch 记录一次快照命中/发布，返回其访问序号。
func (e *Enforcer) touch(snap *tenantSnapshot) {
	snap.lastUsed.Store(e.seq.Add(1))
}

// loadLockSet 是按租户分片的加载锁集合。锁的意图只是「同一租户内串行
// 加载/发布，防止旧 loader 覆盖新 loader」，不同租户互不相关，因此不能
// 共用一把全局锁——那会把所有租户的判定串行化。
type loadLockSet struct {
	mu      sync.Mutex
	entries map[string]*loadLockEntry
}

type loadLockEntry struct {
	mu   sync.Mutex
	refs int
}

// acquire 取到租户专属锁并加锁。entry 在 release 前保持有效。
func (s *loadLockSet) acquire(tenantID string) *loadLockEntry {
	s.mu.Lock()
	if s.entries == nil {
		s.entries = map[string]*loadLockEntry{}
	}
	entry := s.entries[tenantID]
	if entry == nil {
		entry = &loadLockEntry{}
		s.entries[tenantID] = entry
	}
	entry.refs++
	s.mu.Unlock()
	entry.mu.Lock()
	return entry
}

// release 解锁并在无人等待时回收该租户的条目。
func (s *loadLockSet) release(tenantID string, entry *loadLockEntry) {
	entry.mu.Unlock()
	s.mu.Lock()
	entry.refs--
	if entry.refs <= 0 && s.entries[tenantID] == entry {
		delete(s.entries, tenantID)
	}
	s.mu.Unlock()
}

// size 返当前驻留的加载锁数量，供内存回归测试断言锁条目会被回收。
func (s *loadLockSet) size() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

func New(store PolicyStore) *Enforcer {
	return NewWithTTL(store, 0)
}

// NewWithTTL 创建带快照过期时间的 Enforcer；ttl <= 0 时不过期。
//
// 组织路径与角色层级不是可选能力：缺了它们，继承绑定会静默消失，调用方
// 只会看到「没有权限」而查不出装配错误。要么提供 AuthoritativePolicyStore
// 的整份 PolicyView，要么在 PolicyStore 上同时实现 OrgTreeStore 与
// RoleHierarchyStore。ABAC 与互斥角色缺省表示「没有额外规则」，保持可选。
func NewWithTTL(store PolicyStore, ttl time.Duration) *Enforcer {
	if store == nil {
		panic("rbac: policy store is required")
	}
	if _, authoritative := store.(AuthoritativePolicyStore); !authoritative {
		if _, ok := store.(OrgTreeStore); !ok {
			panic("rbac: policy store must provide org paths")
		}
		if _, ok := store.(RoleHierarchyStore); !ok {
			panic("rbac: policy store must provide role hierarchy")
		}
	}
	return &Enforcer{store: store, ttl: ttl, snapshots: map[string]*tenantSnapshot{}}
}

// Check 检查 subject 在租户内是否有权对 resource 执行 action。
// 不传组织作用域时只应用租户级绑定，与历史行为保持一致。
// 需要组织维度判定时使用 CheckInOrg。
func (e *Enforcer) Check(ctx context.Context, tenantID, subject, resource, action string) (bool, error) {
	return e.CheckInOrg(ctx, tenantID, subject, "", resource, action)
}

// CheckInOrg 在指定组织作用域内鉴权。orgID 可以是用户所在组织，也可以是资源归属组织。
// 生效的绑定包括：
//  1. 租户级绑定（OrgID 为空）——所有组织均生效；
//  2. 绑定在 orgID 本身的组织级绑定；
//  3. 绑定在 orgID 的祖先组织且 Inherit=true 的组织级绑定。
//
// 兄弟组织、后代组织上的绑定不会向上生效。
func (e *Enforcer) CheckInOrg(ctx context.Context, tenantID, subject, orgID, resource, action string) (bool, error) {
	action = strings.ToLower(strings.TrimSpace(action))
	if tenantID == "" || subject == "" || resource == "" || action == "" {
		return false, fmt.Errorf("rbac: tenant/subject/resource/action required")
	}
	snap, err := e.getSnapshot(ctx, tenantID)
	if err != nil {
		return false, err
	}
	orgID = snap.normalizeOrgScope(orgID)
	enforcer, err := e.enforcerForSnapshot(snap, tenantID, orgID)
	if err != nil {
		return false, err
	}
	if sodDenied(snap, tenantID, subject, orgID) {
		return false, nil
	}
	// 租户内 subject 加前缀，防止跨租户混淆
	return enforcer.Enforce(tenantID+":"+subject, resource, action)
}

func (e *Enforcer) loadView(ctx context.Context, tenantID string) (PolicyView, error) {
	if authoritative, ok := e.store.(AuthoritativePolicyStore); ok {
		return authoritative.LoadSnapshot(ctx, tenantID)
	}
	policies, err := e.store.LoadPolicies(ctx, tenantID)
	if err != nil {
		return PolicyView{}, err
	}
	bindings, err := e.store.LoadRoleBindings(ctx, tenantID)
	if err != nil {
		return PolicyView{}, err
	}
	// 构造函数已保证非权威 adapter 同时实现这两个接口，缺能力不再静默退化。
	orgPaths, err := e.store.(OrgTreeStore).LoadOrgPaths(ctx, tenantID)
	if err != nil {
		return PolicyView{}, err
	}
	hierarchy, err := e.store.(RoleHierarchyStore).LoadRoleHierarchy(ctx, tenantID)
	if err != nil {
		return PolicyView{}, err
	}
	var abacPolicies []ABACPolicy
	if as, ok := e.store.(ABACPolicyStore); ok {
		abacPolicies, err = as.LoadABACPolicies(ctx, tenantID)
		if err != nil {
			return PolicyView{}, err
		}
	}
	var exclusions []RoleExclusion
	if ss, ok := e.store.(RoleExclusionStore); ok {
		exclusions, err = ss.LoadRoleExclusions(ctx, tenantID)
		if err != nil {
			return PolicyView{}, err
		}
	}

	return PolicyView{Policies: policies, Bindings: bindings, OrgPaths: orgPaths, RoleHierarchy: hierarchy,
		ABACPolicies: abacPolicies, Exclusions: exclusions}, nil
}

// getSnapshot 返回租户当前可用的策略快照：命中时只做一次权威版本读取，
// 未命中才按租户串行重载。
func (e *Enforcer) getSnapshot(ctx context.Context, tenantID string) (*tenantSnapshot, error) {
	authority, authoritative := e.store.(AuthoritativePolicyStore)

	// 快路径：权威版本探测与快照命中都在加载锁之外完成。判定路径每次都要
	// 读一次主库版本（ADR-0004：撤销即时生效），把它放进租户加载锁会让
	// 同一租户的并发判定退化成 1/DB_RTT 的串行吞吐。
	snap, err := e.cachedSnapshot(ctx, tenantID, authority, authoritative)
	if err != nil {
		return nil, err
	}
	if snap != nil {
		return snap, nil
	}

	// 慢路径：只有需要重载时才进入租户加载锁，保证同一租户同时只有一个
	// loader 在写快照，旧 loader 不会覆盖新 loader。锁在无人等待时即回收。
	lock := e.loadLocks.acquire(tenantID)
	defer e.loadLocks.release(tenantID, lock)
	for attempt := 0; attempt < 3; attempt++ {
		var version int64
		if authoritative {
			loaded, err := authority.LoadVersion(ctx, tenantID)
			if err != nil {
				return nil, err
			}
			version = loaded
		}
		e.mu.RLock()
		snap := e.snapshots[tenantID]
		e.mu.RUnlock()
		if snap != nil && snap.usable(version, authoritative, e.ttl) {
			e.touch(snap)
			return snap, nil
		}
		view, err := e.loadView(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		if authoritative {
			current, err := authority.LoadVersion(ctx, tenantID)
			if err != nil {
				return nil, err
			}
			if current != view.Version {
				continue
			}
		}
		snap, err = newTenantSnapshot(view)
		if err != nil {
			return nil, err
		}
		e.publish(tenantID, snap)
		return snap, nil
	}
	return nil, fmt.Errorf("rbac: policy changed during snapshot loading")
}

// cachedSnapshot 在加载锁之外完成「读权威版本 → 命中快照」的快路径。
// 返回 (nil, nil) 表示需要重载。
func (e *Enforcer) cachedSnapshot(ctx context.Context, tenantID string, authority AuthoritativePolicyStore, authoritative bool) (*tenantSnapshot, error) {
	var version int64
	if authoritative {
		current, err := authority.LoadVersion(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		version = current
	}
	e.mu.RLock()
	snap := e.snapshots[tenantID]
	e.mu.RUnlock()
	if !snap.usable(version, authoritative, e.ttl) {
		return nil, nil
	}
	e.touch(snap)
	return snap, nil
}

func newTenantSnapshot(view PolicyView) (*tenantSnapshot, error) {
	hierarchy := view.RoleHierarchy
	if hierarchy == nil {
		hierarchy = NewRoleHierarchy(nil)
	}
	// ABAC 条件树在快照加载时一次性解码并校验，判定热路径不再重复
	// JSON 往返；非法条件让整份快照加载失败（fail-closed）。
	abacPolicies := make([]compiledABACPolicy, 0, len(view.ABACPolicies))
	for _, policy := range view.ABACPolicies {
		if !policy.Enabled {
			continue
		}
		compiled, err := compileABACPolicy(policy)
		if err != nil {
			return nil, err
		}
		abacPolicies = append(abacPolicies, compiled)
	}
	snap := &tenantSnapshot{policies: view.Policies, bindings: view.Bindings, orgPaths: view.OrgPaths,
		roleHierarchy: hierarchy, abacPolicies: abacPolicies, exclusions: view.Exclusions,
		version: view.Version, loadedAt: time.Now(), enforcers: map[string]*casbin.Enforcer{}}
	for _, binding := range view.Bindings {
		if binding.ExpiresAt != nil && (snap.validUntil.IsZero() || binding.ExpiresAt.Before(snap.validUntil)) {
			snap.validUntil = *binding.ExpiresAt
		}
	}
	return snap, nil
}

// publish 发布租户快照，并在超过上限时淘汰最久未用的租户快照。
func (e *Enforcer) publish(tenantID string, snap *tenantSnapshot) {
	e.touch(snap)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.snapshots == nil {
		e.snapshots = map[string]*tenantSnapshot{}
	}
	e.snapshots[tenantID] = snap
	e.evictLocked(tenantID)
}

// evictLocked 把驻留快照数量收敛到 maxTenantSnapshots。keep 是刚发布的租户，
// 同一轮淘汰不能把它自己删掉。被淘汰的租户下一次判定会重新按版本加载。
func (e *Enforcer) evictLocked(keep string) {
	for len(e.snapshots) > maxTenantSnapshots {
		victim := ""
		var oldest int64
		for tenantID, snap := range e.snapshots {
			if tenantID == keep {
				continue
			}
			used := snap.lastUsed.Load()
			if victim == "" || used < oldest {
				victim, oldest = tenantID, used
			}
		}
		if victim == "" {
			return
		}
		delete(e.snapshots, victim)
	}
}

// SnapshotVersion reports only the version actually loaded with policy data.
func (e *Enforcer) SnapshotVersion(ctx context.Context, tenantID string) (int64, error) {
	snap, err := e.getSnapshot(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	return snap.version, nil
}

func (e *Enforcer) getEnforcer(ctx context.Context, tenantID, orgID string) (*casbin.Enforcer, error) {
	snap, err := e.getSnapshot(ctx, tenantID)
	if err != nil {
		return nil, err
	}

	return e.enforcerForSnapshot(snap, tenantID, orgID)
}

func (e *Enforcer) enforcerForSnapshot(snap *tenantSnapshot, tenantID, orgID string) (*casbin.Enforcer, error) {
	// 组织作用域先归一到快照已知的组织，未知 ID 退化为租户级作用域，
	// 避免每个外部传入的字符串都固化一份 Casbin 实例。
	orgID = snap.normalizeOrgScope(orgID)

	snap.mu.RLock()
	en, ok := snap.enforcers[orgID]
	snap.mu.RUnlock()
	if ok {
		return en, nil
	}

	m, err := model.NewModelFromString(defaultModel)
	if err != nil {
		return nil, err
	}
	en, err = casbin.NewEnforcer(m)
	if err != nil {
		return nil, err
	}
	for _, p := range snap.policies {
		if p.TenantID != tenantID && p.TenantID != "" {
			continue
		}
		_, _ = en.AddPolicy(tenantID+":"+p.Role, p.Resource, p.Action, NormalizeEffect(p.Effect))
	}

	// 角色继承：只走 RoleHierarchy 认可的兼容边。不兼容的边和环在这里
	// 都被拒绝，enforcer 不再自行判断作用域或处理脏数据。
	for _, child := range snap.roleHierarchy.Roles() {
		for _, ancestor := range snap.roleHierarchy.Ancestors(child) {
			_, _ = en.AddGroupingPolicy(tenantID+":"+child, tenantID+":"+ancestor)
		}
	}

	for _, b := range snap.bindings {
		if b.TenantID != tenantID && b.TenantID != "" {
			continue
		}
		if !bindingApplies(b, orgID, snap.orgPaths) {
			continue
		}
		_, _ = en.AddGroupingPolicy(tenantID+":"+b.Subject, tenantID+":"+b.Role)
	}

	snap.mu.Lock()
	if existing, found := snap.enforcers[orgID]; found {
		en = existing
	} else {
		snap.trimEnforcersLocked()
		snap.enforcers[orgID] = en
	}
	snap.mu.Unlock()
	return en, nil
}

// bindingApplies 判断角色绑定在给定组织作用域内是否生效。
func bindingApplies(b RoleBinding, scopeOrgID string, orgPaths map[string]string) bool {
	if b.OrgID == "" {
		return true // 租户级绑定
	}
	if b.OrgID == scopeOrgID {
		return true
	}
	if scopeOrgID == "" || !b.Inherit {
		return false
	}
	// 只有目标组织是绑定组织的自身或后代时，才向下继承。
	bindingPath, boundOK := orgPaths[b.OrgID]
	scopePath, scopeOK := orgPaths[scopeOrgID]
	if !boundOK || !scopeOK {
		return false // 无物化路径时无法证明祖先关系，fail closed
	}
	return domain.IsSelfOrDescendant(scopePath, bindingPath)
}

// Invalidate 策略变更时清除租户的所有组织作用域缓存。
func (e *Enforcer) Invalidate(tenantID string) {
	e.mu.Lock()
	delete(e.snapshots, tenantID)
	e.mu.Unlock()
}

// EnsureLoaded 在启动预热/对账时显式加载指定租户的快照（幂等）。
// 失败返回底层错误，调用方据此决定 fail-closed 或重试。
func (e *Enforcer) EnsureLoaded(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return fmt.Errorf("rbac: tenant required for warmup")
	}
	_, err := e.getSnapshot(ctx, tenantID)
	return err
}

// LoadedTenants 返回当前已缓存快照的租户 ID（对账时只需比对已加载租户）。
func (e *Enforcer) LoadedTenants() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]string, 0, len(e.snapshots))
	for tenantID := range e.snapshots {
		out = append(out, tenantID)
	}
	return out
}

// AllRolesForSubject 返回 subject 在该租户下的全部直接角色，**不经过组织作用域过滤**。
// 与 RolesForSubject（租户级 Casbin 实例，只含 OrgID="" 的绑定）不同，它直接读快照
// 的 bindings，因此组织级绑定（如绑定在 org 上的 superadmin）也会返回。
// 用于 ValidateToken 的角色来源：调用方需要知道"这个用户拥有哪些角色"，而不是
// "这个用户在某个组织作用域下能做什么"；后者才该用 Check/CheckInOrg。
// 与 Enforce 共用主库版本校验；撤销后不等待 TTL 或消息传播。
func (e *Enforcer) AllRolesForSubject(ctx context.Context, tenantID, subject string) ([]string, error) {
	snap, err := e.getSnapshot(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return rolesFromSnapshot(snap, tenantID, subject), nil
}

func rolesFromSnapshot(snap *tenantSnapshot, tenantID, subject string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, b := range snap.bindings {
		if b.TenantID != tenantID && b.TenantID != "" {
			continue
		}
		if b.Subject != subject || seen[b.Role] {
			continue
		}
		seen[b.Role] = true
		out = append(out, b.Role)
	}
	return out
}

// PermissionsForSubject 返回 subject 在租户内实际可用的权限码全集，供 OAuth
// 授权面（scope 交集签发）使用。
//
// 签发 scope 不是最终资源授权：资源端仍按作用域调用 CheckInOrg。因此这里
// 与判定面同源的方式是「逐作用域求可签集合，再取并集」，而不是把主体在所有
// 组织的角色和 deny 混成一个租户级集合：
//   - 每个候选作用域（租户级与绑定涉及的组织及其继承子树）按 bindingApplies
//     与角色继承展开生效角色；
//   - 该作用域命中互斥角色（SoD）时整域不产生任何权限码，但不牵连其它作用域；
//   - 生效角色上的 deny 只在该作用域内按与 Check 相同的坐标匹配扣除权限码，
//     组织 B 的 deny 不会抹掉组织 A 上已成立的授权；
//   - 任一作用域允许的权限码进入结果，并集有序去重。
//
// 唯一例外是租户作用域本身命中 SoD：契约明确此时不签发任何业务权限码，
// 即使主体在组织作用域还有可用权限。
//
// 它与 Check/CheckInOrg 共用同一份策略快照与主库版本校验，因此撤销角色后
// 下一次签发立即使用新权限，不会在 TTL 窗口内继续签出旧 scope。
func (e *Enforcer) PermissionsForSubject(ctx context.Context, tenantID, subject string) ([]string, error) {
	snap, err := e.getSnapshot(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if sodDenied(snap, tenantID, subject, "") {
		return []string{}, nil
	}
	hierarchy := snap.roleHierarchy
	if hierarchy == nil {
		hierarchy = NewRoleHierarchy(nil)
	}
	bindings := make([]RoleBinding, 0, len(snap.bindings))
	for _, b := range snap.bindings {
		if !inTenant(b.TenantID, tenantID) || b.Subject != subject {
			continue
		}
		bindings = append(bindings, b)
	}
	if len(bindings) == 0 {
		return []string{}, nil
	}
	allowed := map[string]bool{}
	for _, scopeOrg := range candidateScopes(bindings, snap.orgPaths) {
		roles := map[string]bool{}
		for _, b := range bindings {
			if !bindingApplies(b, scopeOrg, snap.orgPaths) {
				continue
			}
			for role := range effectiveRolesForBinding(b, hierarchy) {
				roles[role] = true
			}
		}
		if len(roles) == 0 || exclusionHit(snap.exclusions, tenantID, roles) {
			continue
		}
		// allow 与 deny 的生效范围完全相同（只来自该作用域实际生效的角色），
		// 差别只在效果；分开收集才能在同一坐标系里做减法。
		allows := make([]Policy, 0, len(snap.policies))
		denies := make([]Policy, 0, len(snap.policies))
		for _, policy := range snap.policies {
			if !inTenant(policy.TenantID, tenantID) || !roles[policy.Role] {
				continue
			}
			// deny 只按坐标生效，不要求声明权限码：缺 Code 的 deny 行在判定面
			// 仍然会拒绝，这里不能因为它没有 scope 取值就跳过扣除。
			if NormalizeEffect(policy.Effect) == "deny" {
				denies = append(denies, policy)
				continue
			}
			if strings.TrimSpace(policy.Code) == "" {
				continue
			}
			allows = append(allows, policy)
		}
		for _, policy := range allows {
			code := strings.TrimSpace(policy.Code)
			// 同一权限码可由多条 allow 行授予；只要有一条坐标没被 deny 覆盖，
			// 该权限码就仍然真实存在，与 Check 对该坐标的结论一致。
			if allowed[code] || deniedByAnyPolicy(denies, policy) {
				continue
			}
			allowed[code] = true
		}
	}
	out := make([]string, 0, len(allowed))
	for code := range allowed {
		out = append(out, code)
	}
	sort.Strings(out)
	return out, nil
}

// deniedByAnyPolicy 判断某条 allow 策略的权限坐标是否被任一 deny 策略覆盖。
// 与 Check 的 Casbin 模型共用 MatchResource/MatchAction：resource 走
// keyMatch2，动作相等或 deny 声明 "*" 即覆盖。
func deniedByAnyPolicy(denies []Policy, allow Policy) bool {
	for _, deny := range denies {
		if MatchResource(deny.Resource, allow.Resource) && MatchAction(deny.Action, allow.Action) {
			return true
		}
	}
	return false
}

// RolesForSubject 返回 subject 在租户级作用域的直接角色（供 SDK/前端使用）。
func (e *Enforcer) RolesForSubject(ctx context.Context, tenantID, subject string) ([]string, error) {
	return e.RolesForSubjectInOrg(ctx, tenantID, subject, "")
}

// RolesForSubjectInOrg 返回 subject 在指定组织作用域内的直接角色。
func (e *Enforcer) RolesForSubjectInOrg(ctx context.Context, tenantID, subject, orgID string) ([]string, error) {
	en, err := e.getEnforcer(ctx, tenantID, orgID)
	if err != nil {
		return nil, err
	}
	roles, err := en.GetRolesForUser(tenantID + ":" + subject)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		out = append(out, strings.TrimPrefix(r, tenantID+":"))
	}
	return out, nil
}

// Decision binds the allow result and roles to the version actually loaded.
type Decision struct {
	Allowed bool
	Roles   []string
	Version int64
}

func (e *Enforcer) Evaluate(ctx context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (Decision, error) {
	snap, err := e.getSnapshot(ctx, tenantID)
	if err != nil {
		return Decision{}, err
	}
	allowed, err := e.checkWithSnapshot(snap, tenantID, subject, orgID, resource, action, attrs)
	if err != nil {
		return Decision{}, err
	}
	return Decision{Allowed: allowed, Roles: rolesFromSnapshot(snap, tenantID, subject), Version: snap.version}, nil
}
