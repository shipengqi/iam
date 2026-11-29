package tenantadmission

import (
	"context"
	"sync"
)

// requestMemo 把一次成功的准入结果绑定到请求上下文，供同一请求内后续
// Admit 调用复用。它不是缓存：生命周期严格等于单个请求，不跨请求存活，
// 因此不会引入陈旧策略或地域判定——每次新请求首次 Admit 仍会做完整新鲜度
// 检查与地域 gate。
//
// 存在的理由：/oauth2/authorize 账密分支会经过 ssoConfig、Login.configFor、
// Flow.Authorize 三处 Admit。纵深防御要求三处都调用 Admit（防止绕过 handler
// 的调用方直接签发），但缓存命中时每处都会各查一次 LoadVersion，性能放大。
// 用请求级 memo 让后两处复用首次结果：调用次数不变（纵深防御保留），底层
// LoadVersion 只查一次。
type requestMemo struct {
	mu      sync.Mutex
	entries map[string]*Admission
}

type requestMemoKey struct{}

// WithRequestMemo 在请求入口创建空的准入备忘录。
// 只有 handler 在请求开始时调用一次；下游 module 不调用它。
func WithRequestMemo(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestMemoKey{}, &requestMemo{entries: map[string]*Admission{}})
}

// memoized 包装任意 TenantAdmission：同一请求内，同租户的首次 Admit 结果
// 会被后续同租户调用复用；不同租户、无 memo、或首次失败都不复用。
// 失败不写 memo 是关键——保证 fail-closed 调用方每次都重新走完整准入。
type memoized struct {
	inner TenantAdmission
}

// NewRequestMemoized 用请求级复用能力包装准入 seam。
// 装配期使用；生产与测试均可包裹任意实现（Service / StubAdmission）。
func NewRequestMemoized(inner TenantAdmission) TenantAdmission {
	if inner == nil {
		return inner // 交由内层 MustAdmission 在构造期处理 nil，避免掩盖装配错误
	}
	return &memoized{inner: inner}
}

func (m *memoized) Admit(ctx context.Context, tenantID string) (*Admission, error) {
	memo, _ := ctx.Value(requestMemoKey{}).(*requestMemo)
	if memo != nil {
		memo.mu.Lock()
		adm, ok := memo.entries[tenantID]
		memo.mu.Unlock()
		if ok {
			return adm, nil
		}
	}
	adm, err := m.inner.Admit(ctx, tenantID)
	if err != nil || adm == nil {
		return adm, err // 失败/空结果绝不写 memo
	}
	if memo != nil {
		memo.mu.Lock()
		memo.entries[tenantID] = adm
		memo.mu.Unlock()
	}
	return adm, nil
}

func (m *memoized) Invalidate(tenantID string) { m.inner.Invalidate(tenantID) }

var _ TenantAdmission = (*memoized)(nil)
