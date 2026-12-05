package credentialgate

import (
	"context"
	"fmt"
	"sync"
)

// gateMemo binds one request's gate decisions to the request context. It is a
// deduplication aid, not a cache: entries die with the request, and a full
// decision is still made on the first Check of every distinct fact set.
//
// The issuance path checks the same facts several times (authorization-code
// exchange guard, access-token signing, ID-token signing). Without this memo
// each check repeats an authoritative credential-generation read, a client
// policy read and the revocation lookups.
type gateMemo struct {
	mu      sync.Mutex
	entries map[string]error
}

type gateMemoKey struct{}

// WithMemo attaches an empty decision memo to a request context. Only HTTP /
// RPC entry points call it; modules never create one themselves.
func WithMemo(ctx context.Context) context.Context {
	return context.WithValue(ctx, gateMemoKey{}, &gateMemo{entries: map[string]error{}})
}

// memoized decorates a Gate with request-scoped decision deduplication.
type memoized struct{ inner Gate }

// Memoized wraps a Gate. A nil gate stays nil so assembly mistakes still fail
// closed instead of silently turning into an "allow" adapter.
func Memoized(g Gate) Gate {
	if g == nil {
		return nil
	}
	return &memoized{inner: g}
}

func (m *memoized) HasClientPolicy() bool { return m.inner.HasClientPolicy() }

func (m *memoized) Check(ctx context.Context, op Operation, facts Facts) error {
	memo, _ := ctx.Value(gateMemoKey{}).(*gateMemo)
	if memo == nil {
		return m.inner.Check(ctx, op, facts)
	}
	key := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%d|%d",
		op, facts.ActorType, facts.TenantID, facts.UserID, facts.ClientID, facts.SessionID,
		facts.FamilyID, facts.JTI, facts.Scope, facts.Audience, facts.Grant,
		facts.CredentialVersion, facts.IssuedAt)
	memo.mu.Lock()
	err, ok := memo.entries[key]
	memo.mu.Unlock()
	if ok {
		return err
	}
	// 失败也写入：同一请求内权威状态不会自行恢复，重复查询只会放大延迟。
	err = m.inner.Check(ctx, op, facts)
	memo.mu.Lock()
	memo.entries[key] = err
	memo.mu.Unlock()
	return err
}

var _ Gate = (*memoized)(nil)
