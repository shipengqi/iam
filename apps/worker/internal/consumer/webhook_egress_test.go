package consumer

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/netguard"
)

func TestIsPublicWebhookAddr(t *testing.T) {
	blocked := []string{
		"0.0.0.0", "127.0.0.1", "127.255.255.254", "10.1.2.3", "172.16.0.1", "172.31.255.255",
		"192.168.1.1", "169.254.169.254", "100.64.0.1", "192.0.0.8", "192.0.2.5", "192.88.99.1",
		"198.18.0.1", "198.51.100.7", "203.0.113.9", "224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::", "::1", "fc00::1", "fd12:3456::1", "fe80::1", "ff02::1", "2001:db8::1",
		"64:ff9b::10.0.0.5", "2002:0a00:0001::1",
		// 4-in-6 必须按 IPv4 规则判定，否则私有段会被 IPv6 前缀绕过。
		"::ffff:10.0.0.5", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if netguard.IsPublicAddr(addr) {
			t.Errorf("%s must be blocked", raw)
		}
	}

	allowed := []string{"93.184.216.34", "1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "2001:4860:4860::8888"}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if !netguard.IsPublicAddr(addr) {
			t.Errorf("%s must be allowed", raw)
		}
	}
}

// fakeResolver 返回固定的解析结果，并记录被查询的主机名。
type fakeResolver struct {
	addrs []string
	err   error
	hosts []string
}

func (f *fakeResolver) lookup(_ context.Context, host string) ([]net.IPAddr, error) {
	f.hosts = append(f.hosts, host)
	if f.err != nil {
		return nil, f.err
	}
	out := make([]net.IPAddr, 0, len(f.addrs))
	for _, raw := range f.addrs {
		out = append(out, net.IPAddr{IP: net.ParseIP(raw)})
	}
	return out, nil
}

// recordingDial 记录被拨号的目标地址；默认直接失败，测试不需要真连接。
type recordingDial struct {
	mu    sync.Mutex
	addrs []string
	conn  func(ctx context.Context, addr string) (net.Conn, error)
}

func (d *recordingDial) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, addr)
	d.mu.Unlock()
	if d.conn != nil {
		return d.conn(ctx, addr)
	}
	return nil, errors.New("test dial stopped")
}

func (d *recordingDial) recorded() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addrs...)
}

func TestWebhookDialBindsToValidatedIP(t *testing.T) {
	resolver := &fakeResolver{addrs: []string{"93.184.216.34"}}
	dial := &recordingDial{}
	client := newWebhookClient(resolver.lookup, dial.dial)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://hooks.example.com/iam", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(req); err == nil {
		t.Fatal("test dial must fail the request")
	}
	if len(resolver.hosts) != 1 || resolver.hosts[0] != "hooks.example.com" {
		t.Fatalf("resolved hosts = %v", resolver.hosts)
	}
	// 连接必须固定到已校验的 IP，而不是让传输层再解析一次（DNS rebinding 窗口）。
	if got := dial.recorded(); len(got) != 1 || got[0] != "93.184.216.34:80" {
		t.Fatalf("dialed = %v, want [93.184.216.34:80]", got)
	}
}

func TestWebhookDialRejectsNonPublicResolution(t *testing.T) {
	cases := []struct {
		name  string
		addrs []string
	}{
		{name: "loopback", addrs: []string{"127.0.0.1"}},
		{name: "private", addrs: []string{"10.0.0.5"}},
		{name: "link local metadata", addrs: []string{"169.254.169.254"}},
		{name: "cgnat", addrs: []string{"100.64.1.1"}},
		{name: "ipv6 ula", addrs: []string{"fd00::1"}},
		// 公有 + 私有混合也要整体拒绝：只挑安全的那个会留下轮换窗口。
		{name: "mixed", addrs: []string{"93.184.216.34", "10.0.0.5"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resolver := &fakeResolver{addrs: tc.addrs}
			dial := &recordingDial{}
			client := newWebhookClient(resolver.lookup, dial.dial)

			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://hooks.example.com/iam", strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Do(req)
			if !errors.Is(err, netguard.ErrTargetBlocked) {
				t.Fatalf("err = %v, want netguard.ErrTargetBlocked", err)
			}
			if got := dial.recorded(); len(got) != 0 {
				t.Fatalf("must not dial a rejected target, dialed = %v", got)
			}
		})
	}
}

func TestWebhookDialRejectsPrivateLiteral(t *testing.T) {
	// 写入期校验被绕过（历史行、直接改库）时，字面量地址仍要在拨号前拦住。
	for _, target := range []string{
		"http://127.0.0.1:8080/hook", "http://10.0.0.5/hook", "http://[::1]:8080/hook",
		"http://169.254.169.254/latest/meta-data",
	} {
		resolver := &fakeResolver{}
		dial := &recordingDial{}
		client := newWebhookClient(resolver.lookup, dial.dial)
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, target, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Do(req); !errors.Is(err, netguard.ErrTargetBlocked) {
			t.Fatalf("%s: err = %v, want netguard.ErrTargetBlocked", target, err)
		}
		if got := dial.recorded(); len(got) != 0 {
			t.Fatalf("%s: must not dial, dialed = %v", target, got)
		}
		if len(resolver.hosts) != 0 {
			t.Fatalf("%s: literal address must not be resolved, lookups = %v", target, resolver.hosts)
		}
	}
}

func TestWebhookDialRejectsResolutionFailure(t *testing.T) {
	resolver := &fakeResolver{err: errors.New("nxdomain")}
	dial := &recordingDial{}
	client := newWebhookClient(resolver.lookup, dial.dial)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://hooks.example.com/iam", strings.NewReader("{}"))
	if _, err := client.Do(req); !errors.Is(err, netguard.ErrTargetBlocked) {
		t.Fatalf("err = %v, want netguard.ErrTargetBlocked", err)
	}
	if got := dial.recorded(); len(got) != 0 {
		t.Fatalf("must not dial after a failed lookup, dialed = %v", got)
	}
}

// TestWebhookDialAllowsPublicLiteral 记录一个有意的取舍：公网 IP 字面量不需要
// 解析，校验通过后直接连接；被拒的只有非公网字面量。
func TestWebhookDialAllowsPublicLiteral(t *testing.T) {
	resolver := &fakeResolver{}
	dial := &recordingDial{}
	client := newWebhookClient(resolver.lookup, dial.dial)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://93.184.216.34/iam", strings.NewReader("{}"))
	if _, err := client.Do(req); err == nil {
		t.Fatal("test dial must fail the request")
	}
	if got := dial.recorded(); len(got) != 1 || got[0] != "93.184.216.34:443" {
		t.Fatalf("dialed = %v, want [93.184.216.34:443]", got)
	}
	if len(resolver.hosts) != 0 {
		t.Fatalf("literal address must not be resolved, lookups = %v", resolver.hosts)
	}
}

// localTransport 让受检客户端连到本地 httptest 服务器：解析结果仍走公网判定，
// 只有实际连接被重定向到 127.0.0.1，用来验证重定向与响应体上限这类真实传输行为。
func localTransport(t *testing.T, srv *httptest.Server) *http.Client {
	t.Helper()
	resolver := &fakeResolver{addrs: []string{"93.184.216.34"}}
	dial := &recordingDial{conn: func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}}
	return newWebhookClient(resolver.lookup, dial.dial)
}

func TestWebhookClientDoesNotFollowRedirect(t *testing.T) {
	var redirected atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			redirected.Store(true)
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	client := localTransport(t, srv)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://hooks.example.com/iam", strings.NewReader("{}"))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("status = %d, want 307 returned as-is", resp.StatusCode)
	}
	if redirected.Load() {
		t.Fatal("redirect target must never be requested")
	}
}

func TestNewWebhookClientHasHardTimeout(t *testing.T) {
	client := NewWebhookClient()
	if client.Timeout != webhookTimeout {
		t.Fatalf("timeout = %v, want %v", client.Timeout, webhookTimeout)
	}
	if client.CheckRedirect == nil {
		t.Fatal("redirects must be constrained")
	}
	if err := client.CheckRedirect(&http.Request{}, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("CheckRedirect = %v, want ErrUseLastResponse", err)
	}
	// 连接池必须走受检拨号器，否则超时与目标校验都会被绕过。
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.DialContext == nil {
		t.Fatalf("transport = %T, want *http.Transport with guarded DialContext", client.Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("webhook transport must not inherit HTTP_PROXY")
	}
}

// TestDelivererDefaultsToGuardedClient 证明 nil 客户端不再是 http.DefaultClient：
// 指向环回的订阅必须在建立连接前失败。
func TestDelivererDefaultsToGuardedClient(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))
	defer srv.Close()

	d := NewDeliverer(nil, 1, 0)
	sub := WebhookSubscription{ID: "wh_1", TenantID: "t_1", URL: srv.URL, Secret: "s", Events: []string{"*"}}
	err := d.Deliver(context.Background(), sub, testEvent())
	if !errors.Is(err, netguard.ErrTargetBlocked) {
		t.Fatalf("err = %v, want netguard.ErrTargetBlocked", err)
	}
	if hits != 0 {
		t.Fatalf("loopback receiver must never be reached, hits = %d", hits)
	}
}

func TestWebhookDelivererBoundsResponseDrain(t *testing.T) {
	// 接收方回吐 1MiB 响应体：读取必须在 64KiB 处停下，而不是把整个流拖完。
	body := &countingBody{remain: 1 << 20}
	d := NewDeliverer(fakeDoer{resp: &http.Response{
		StatusCode: http.StatusOK, Body: body, Header: http.Header{},
	}}, 1, 0)
	sub := WebhookSubscription{ID: "wh_1", TenantID: "t_1", URL: "https://hooks.example.com/iam", Secret: "s", Events: []string{"*"}}
	if err := d.Deliver(context.Background(), sub, testEvent()); err != nil {
		t.Fatal(err)
	}
	if body.read != webhookMaxResponseBytes {
		t.Fatalf("drained %d bytes, want %d", body.read, webhookMaxResponseBytes)
	}
}

type countingBody struct {
	read   int
	remain int
}

func (b *countingBody) Read(p []byte) (int, error) {
	if b.remain <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > b.remain {
		n = b.remain
	}
	for i := 0; i < n; i++ {
		p[i] = 'x'
	}
	b.remain -= n
	b.read += n
	return n, nil
}

func (b *countingBody) Close() error { return nil }

type fakeDoer struct {
	resp *http.Response
	err  error
}

func (f fakeDoer) Do(*http.Request) (*http.Response, error) { return f.resp, f.err }

// testEvent 构造一个订阅全部事件的最小信封，避免每个用例重复写字面量。
func testEvent() mq.Event {
	return mq.Event{ID: "evt_1", Type: "audit.logged", TenantID: "t_1"}
}
