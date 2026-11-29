package auth

import "sync"

// SnapshotInvalidator 是一个可失效的快照 adapter。
// rbac.Enforcer、ABAC 引擎、以及 auth-service 的 ConfigReader 都满足此 seam。
type SnapshotInvalidator interface {
	Invalidate(tenantID string)
}

// SnapshotFreshness 是本进程内所有快照新鲜度的统一 seam。
//
// 之前一个 policy.changed 事件只会命中 Enforcer，ABAC 由各 CRUD handler 自行
// 失效，ConfigReader.Invalidate 更是无人调用——新鲜度没有 locality。
// 现在所有本地快照都注册到这里：一个失效请求 → 一个 seam → N 个 adapter。
//
// 三重保证不因此削弱：MQ 广播仍然驱动本 module；各快照自身的 version 对账
// 与 TTL 过期仍留在各自 implementation 内作为兜底（架构 §6.3 / §4.15）。
type SnapshotFreshness struct {
	mu       sync.RWMutex
	adapters []SnapshotInvalidator
}

func NewSnapshotFreshness(adapters ...SnapshotInvalidator) *SnapshotFreshness {
	f := &SnapshotFreshness{}
	for _, a := range adapters {
		if a != nil {
			f.adapters = append(f.adapters, a)
		}
	}
	return f
}

// Register 增加一个快照 adapter；nil 被忽略。装配期调用，运行期只读。
func (f *SnapshotFreshness) Register(adapters ...SnapshotInvalidator) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range adapters {
		if a != nil {
			f.adapters = append(f.adapters, a)
		}
	}
}

// Invalidate 失效指定租户的所有快照。这是 module 对外唯一的 interface。
func (f *SnapshotFreshness) Invalidate(tenantID string) {
	if f == nil || tenantID == "" {
		return
	}
	f.mu.RLock()
	adapters := append([]SnapshotInvalidator(nil), f.adapters...)
	f.mu.RUnlock()
	for _, a := range adapters {
		a.Invalidate(tenantID)
	}
}
