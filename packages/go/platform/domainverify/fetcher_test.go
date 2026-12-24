package domainverify

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/netguard"
)

func TestValidateChallengeUsesExactResourceAndChallenge(t *testing.T) {
	doc := Document{Resource: "https://api.example.com", IAMChallenge: "abc123"}
	if err := ValidateChallenge(doc, "api.example.com", "abc123"); err != nil {
		t.Fatalf("valid document rejected: %v", err)
	}
	doc.Resource = "https://api.example.com/"
	if err := ValidateChallenge(doc, "api.example.com", "abc123"); !errors.Is(err, ErrInvalidDoc) {
		t.Fatalf("trailing slash must fail: %v", err)
	}
	doc.Resource = "https://api.example.com"
	if err := ValidateChallenge(doc, "api.example.com", "wrong"); !errors.Is(err, ErrInvalidDoc) {
		t.Fatalf("challenge mismatch must fail: %v", err)
	}
}

func TestHTTPFetcherDisablesIdleConnectionReuseAndProxy(t *testing.T) {
	fetcher := NewHTTPFetcher()
	transport, ok := fetcher.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", fetcher.client.Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("domain verify transport must explicitly disable Proxy")
	}
	if !transport.DisableKeepAlives {
		t.Fatal("domain verify transport must not keep idle connections")
	}
	if transport.MaxIdleConns > 1 || transport.MaxIdleConnsPerHost > 1 {
		t.Fatalf("idle connection caps = %d/%d, want <= 1", transport.MaxIdleConns, transport.MaxIdleConnsPerHost)
	}
}

func TestFetcherBlocksPrivateDNSAndDialsResolvedIP(t *testing.T) {
	dialed := ""
	fetcher := newHTTPFetcher(
		func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		},
		func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = addr
			return nil, errors.New("unexpected dial")
		},
	)
	if _, err := fetcher.Fetch(context.Background(), "api.example.com"); !errors.Is(err, netguard.ErrTargetBlocked) {
		t.Fatalf("private DNS error = %v, want netguard.ErrTargetBlocked", err)
	}
	if dialed != "" {
		t.Fatalf("private address was dialed: %s", dialed)
	}

	fetcher = newHTTPFetcher(
		func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
		},
		func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = addr
			return nil, errors.New("stop here")
		},
	)
	_, _ = fetcher.Fetch(context.Background(), "api.example.com")
	if dialed != "1.1.1.1:443" {
		t.Fatalf("dialed = %q, want resolved IP 1.1.1.1:443", dialed)
	}
}

type stubSweepStore struct {
	rows        []domain.AppVerifiedDomain
	advanced    bool
	marked      map[string]time.Time
	markedCtxes map[string]string
}

func (s *stubSweepStore) Due(_ context.Context, now time.Time, limit int) ([]domain.AppVerifiedDomain, error) {
	var out []domain.AppVerifiedDomain
	for _, r := range s.rows {
		if (r.Status == statusVerified || r.Status == statusExpired) && r.ExpiresAt != nil && !r.ExpiresAt.After(now) {
			out = append(out, r)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (s *stubSweepStore) Advance(_ context.Context, _ time.Time) error {
	s.advanced = true
	return nil
}

func (s *stubSweepStore) MarkVerified(ctx context.Context, row domain.AppVerifiedDomain, _, expiresAt time.Time) error {
	tid, _ := domain.TenantIDFromContext(ctx)
	s.marked[row.TenantID+":"+row.Domain] = expiresAt
	s.markedCtxes[row.TenantID+":"+row.Domain] = tid
	return nil
}

type stubFetcher struct {
	docs map[string]Document
	err  map[string]error
}

func (f stubFetcher) Fetch(_ context.Context, name string) (Document, error) {
	if err := f.err[name]; err != nil {
		return Document{}, err
	}
	return f.docs[name], nil
}

// TestSweeperRunsCrossTenantWithoutTenantContext 证明 Sweeper 接收无租户 context.Background()
// 即可推进多租户状态，并为每条记录绑定对应 TenantID 完成复验续期（修复原 adminapp 逐小时报错缺陷）。
func TestSweeperRunsCrossTenantWithoutTenantContext(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	past := now.Add(-time.Hour)
	store := &stubSweepStore{
		rows: []domain.AppVerifiedDomain{
			{TenantID: "t1", AppID: "app1", Domain: "a.example.com", Challenge: "ch-a", Status: statusVerified, ExpiresAt: &past},
			{TenantID: "t2", AppID: "app2", Domain: "b.example.com", Challenge: "ch-b", Status: statusExpired, ExpiresAt: &past},
		},
		marked:      map[string]time.Time{},
		markedCtxes: map[string]string{},
	}
	fetcher := stubFetcher{
		docs: map[string]Document{
			"a.example.com": {Resource: "https://a.example.com", IAMChallenge: "ch-a"},
		},
		err: map[string]error{
			"b.example.com": errors.New("unreachable"),
		},
	}
	sweeper, err := NewSweeper(store, fetcher, time.Hour, 50)
	if err != nil {
		t.Fatal(err)
	}
	sweeper.now = func() time.Time { return now }

	// 无租户上下文（模拟 worker 后台定时器）
	reverified, err := sweeper.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if !store.advanced {
		t.Fatal("Advance was not called")
	}
	if reverified != 1 {
		t.Fatalf("reverified = %d, want 1", reverified)
	}
	if got := store.markedCtxes["t1:a.example.com"]; got != "t1" {
		t.Fatalf("MarkVerified tenant ctx = %q, want t1", got)
	}
	if exp := store.marked["t1:a.example.com"]; !exp.Equal(now.Add(ValidityPeriod)) {
		t.Fatalf("renewed expires_at = %v, want %v", exp, now.Add(ValidityPeriod))
	}
	if _, ok := store.marked["t2:b.example.com"]; ok {
		t.Fatal("failed reverification must not be marked verified")
	}
}
