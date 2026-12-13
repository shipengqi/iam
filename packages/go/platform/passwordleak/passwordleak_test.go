package passwordleak_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/passwordleak"
)

// 测试统一用离线字典里没有的密码，保证 Check 一定走到远端分支。
const uniquePassword = "unique-password-for-hibp"

func newHIBPChecker(t *testing.T, baseURL string) passwordleak.Checker {
	t.Helper()
	c, err := passwordleak.New(passwordleak.Config{
		Mode:    passwordleak.ModeHIBP,
		APIKey:  "secret",
		BaseURL: baseURL,
		Timeout: time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

func TestOfflineCheckerUsesBuiltInDictionary(t *testing.T) {
	c := passwordleak.Offline()
	leaked, err := c.Check(context.Background(), "123456")
	if err != nil || !leaked {
		t.Fatalf("offline leaked = %v, %v", leaked, err)
	}
	leaked, err = c.Check(context.Background(), "correct-horse-battery-staple")
	if err != nil || leaked {
		t.Fatalf("offline unique = %v, %v", leaked, err)
	}
}

// CORE-04 回归：HIBP Pwned Passwords 只有 /range/{5-hex}，没有 /v3 前缀。
// 路径一旦退回 /v3/range/，真实服务会对每个请求返回 404。
func TestHIBPRequestsUnversionedRangePath(t *testing.T) {
	full := domain.SHA1Hex(uniquePassword)
	var seenMethod, seenPath, seenRawQuery, seenKey, seenUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenMethod = r.Method
		seenPath = r.URL.Path
		seenRawQuery = r.URL.RawQuery
		seenKey = r.Header.Get("hibp-api-key")
		seenUA = r.Header.Get("User-Agent")
		w.Write([]byte(strings.ToUpper(full[5:]) + ":3\r\nOTHER:1\r\n"))
	}))
	defer srv.Close()

	leaked, err := newHIBPChecker(t, srv.URL).Check(context.Background(), uniquePassword)
	if err != nil || !leaked {
		t.Fatalf("hibp leaked = %v, %v", leaked, err)
	}
	if want := "/range/" + full[:5]; seenPath != want {
		t.Fatalf("path = %q, want %q", seenPath, want)
	}
	if strings.Contains(seenPath, "v3") {
		t.Fatalf("path %q must not carry a version prefix", seenPath)
	}
	if strings.Contains(seenPath, full) {
		t.Fatalf("path %q leaked the full SHA-1", seenPath)
	}
	if seenMethod != http.MethodGet {
		t.Fatalf("method = %q, want GET", seenMethod)
	}
	if seenRawQuery != "" {
		t.Fatalf("raw query = %q, want empty (prefix belongs in the path)", seenRawQuery)
	}
	if seenKey != "secret" || !strings.Contains(seenUA, "iam-passwordleak") {
		t.Fatalf("headers: key=%q ua=%q", seenKey, seenUA)
	}
}

func TestHIBPKeepsBaseURLPathPrefix(t *testing.T) {
	full := domain.SHA1Hex(uniquePassword)
	cases := map[string]string{
		"/hibp":  "/hibp/range/" + full[:5],
		"/hibp/": "/hibp/range/" + full[:5],
	}
	for basePath, wantPath := range cases {
		t.Run(basePath, func(t *testing.T) {
			var seenPath string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seenPath = r.URL.Path
				w.Write([]byte("0000000000000000000000000000000000A:1\r\n"))
			}))
			defer srv.Close()
			if _, err := newHIBPChecker(t, srv.URL+basePath).Check(context.Background(), uniquePassword); err != nil {
				t.Fatalf("Check: %v", err)
			}
			if seenPath != wantPath {
				t.Fatalf("path = %q, want %q", seenPath, wantPath)
			}
		})
	}
}

// CORE-04 回归：404 不是「未泄露」。端点本身不会 404，出现 404 说明
// 路径或基地址配错，必须让调用方看到 503，而不是静默放行。
func TestHIBPNotFoundIsUnavailable(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()

	leaked, err := newHIBPChecker(t, srv.URL).Check(context.Background(), uniquePassword)
	if leaked {
		t.Fatal("404 must not be reported as leaked")
	}
	if !errors.Is(err, passwordleak.ErrUnavailable) {
		t.Fatalf("404 err = %v, want ErrUnavailable", err)
	}
	if hits != 1 {
		t.Fatalf("remote hits = %d, want 1", hits)
	}
	// 错误信息可以带 5 位前缀，但绝不能带完整 SHA-1。
	if strings.Contains(err.Error(), domain.SHA1Hex(uniquePassword)) {
		t.Fatalf("error %q leaked the full SHA-1", err)
	}
}

func TestHIBPNotLeakedWhenSuffixAbsent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 同前缀下的其它后缀：都不该命中。
		io.WriteString(w, "0000000000000000000000000000000000A:1\r\n")
		io.WriteString(w, "1111111111111111111111111111111111B:2\r\n")
	}))
	defer srv.Close()

	leaked, err := newHIBPChecker(t, srv.URL).Check(context.Background(), uniquePassword)
	if err != nil || leaked {
		t.Fatalf("no suffix match = %v, %v", leaked, err)
	}
}

func TestHIBPSuffixMatchIsCaseInsensitive(t *testing.T) {
	full := domain.SHA1Hex(uniquePassword)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 真实 HIBP 返回大写；这里故意小写并带首尾空白，验证比对不依赖大小写。
		io.WriteString(w, "  "+strings.ToLower(full[5:])+":42  \r\n")
	}))
	defer srv.Close()

	leaked, err := newHIBPChecker(t, srv.URL).Check(context.Background(), uniquePassword)
	if err != nil || !leaked {
		t.Fatalf("lowercase suffix = %v, %v", leaked, err)
	}
}

func TestHIBPIgnoresMalformedAndPaddedLines(t *testing.T) {
	full := domain.SHA1Hex(uniquePassword)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Add-Padding 与空行/无冒号行不应导致误判或读取失败。
		io.WriteString(w, "\r\n")
		io.WriteString(w, "no-colon-line\r\n")
		io.WriteString(w, "0000000000000000000000000000000000A:0\r\n")
		io.WriteString(w, strings.ToUpper(full[5:])+":7\r\n")
	}))
	defer srv.Close()

	leaked, err := newHIBPChecker(t, srv.URL).Check(context.Background(), uniquePassword)
	if err != nil || !leaked {
		t.Fatalf("padded body = %v, %v", leaked, err)
	}
}

func TestHIBPUnavailableDoesNotFallBackToNotLeaked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	c := newHIBPChecker(t, srv.URL)

	leaked, err := c.Check(context.Background(), uniquePassword)
	if !errors.Is(err, passwordleak.ErrUnavailable) || leaked {
		t.Fatalf("remote failure = %v, %v", leaked, err)
	}
	// 离线命中不依赖网络，远端故障时仍然拒绝。
	leaked, err = c.Check(context.Background(), "123456")
	if err != nil || !leaked {
		t.Fatalf("offline hit = %v, %v", leaked, err)
	}
}

func TestHIBPClientFailureIsUnavailable(t *testing.T) {
	// handler 一直等到客户端放弃：超时/取消后请求上下文结束，handler 随之返回，
	// srv.Close() 不会挂住。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	t.Run("configured timeout", func(t *testing.T) {
		c, err := passwordleak.New(passwordleak.Config{
			Mode:    passwordleak.ModeHIBP,
			APIKey:  "secret",
			BaseURL: srv.URL,
			Timeout: 30 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		leaked, err := c.Check(context.Background(), uniquePassword)
		if !errors.Is(err, passwordleak.ErrUnavailable) || leaked {
			t.Fatalf("timeout = %v, %v", leaked, err)
		}
	})

	t.Run("context canceled", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		leaked, err := newHIBPChecker(t, srv.URL).Check(ctx, uniquePassword)
		if !errors.Is(err, passwordleak.ErrUnavailable) || leaked {
			t.Fatalf("canceled = %v, %v", leaked, err)
		}
	})
}

// 响应被读取上限截断时必须报不可用：否则命中行可能落在截断之后，
// 而被静默判为「未泄露」。
func TestHIBPTruncatedResponseIsUnavailable(t *testing.T) {
	full := domain.SHA1Hex(uniquePassword)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		line := "0000000000000000000000000000000000A:1\r\n" // 39 字节
		block := strings.Repeat(line, 100)                  // 3900 字节
		for i := 0; i < 2200; i++ {                         // ≈ 8.58 MB，超过 8 MiB 上限
			if _, err := io.WriteString(w, block); err != nil {
				return
			}
		}
		io.WriteString(w, strings.ToUpper(full[5:])+":9\r\n") // 落在上限之后
	}))
	defer srv.Close()

	leaked, err := newHIBPChecker(t, srv.URL).Check(context.Background(), uniquePassword)
	if leaked {
		t.Fatal("truncated response must not report leaked")
	}
	if !errors.Is(err, passwordleak.ErrUnavailable) {
		t.Fatalf("truncated err = %v, want ErrUnavailable", err)
	}
}

func TestConfigValidationFailsAtConstruction(t *testing.T) {
	cases := map[string]passwordleak.Config{
		"unsupported mode":   {Mode: "weird"},
		"missing api key":    {Mode: "hibp"},
		"blank api key":      {Mode: "hibp", APIKey: "   "},
		"not a url":          {Mode: "hibp", APIKey: "k", BaseURL: "not a url"},
		"missing host":       {Mode: "hibp", APIKey: "k", BaseURL: "https://"},
		"unsupported scheme": {Mode: "hibp", APIKey: "k", BaseURL: "ftp://api.pwnedpasswords.com"},
		"query in base":      {Mode: "hibp", APIKey: "k", BaseURL: "https://api.pwnedpasswords.com/?x=1"},
		"fragment in base":   {Mode: "hibp", APIKey: "k", BaseURL: "https://api.pwnedpasswords.com/#x"},
		"userinfo in base":   {Mode: "hibp", APIKey: "k", BaseURL: "https://u:p@api.pwnedpasswords.com"},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := passwordleak.New(cfg); err == nil {
				t.Fatalf("expected config error for %+v", cfg)
			}
		})
	}
}

func TestFromEnv(t *testing.T) {
	t.Run("offline by default", func(t *testing.T) {
		t.Setenv(passwordleak.EnvMode, "")
		t.Setenv(passwordleak.EnvAPIKey, "")
		c, err := passwordleak.FromEnv()
		if err != nil {
			t.Fatalf("FromEnv: %v", err)
		}
		if leaked, err := c.Check(context.Background(), "123456"); err != nil || !leaked {
			t.Fatalf("offline leaked = %v, %v", leaked, err)
		}
		if leaked, err := c.Check(context.Background(), uniquePassword); err != nil || leaked {
			t.Fatalf("offline unique = %v, %v", leaked, err)
		}
	})

	t.Run("hibp without key fails", func(t *testing.T) {
		t.Setenv(passwordleak.EnvMode, passwordleak.ModeHIBP)
		t.Setenv(passwordleak.EnvAPIKey, "")
		if _, err := passwordleak.FromEnv(); err == nil {
			t.Fatal("expected error for hibp mode without API key")
		}
	})

	t.Run("malformed timeout fails", func(t *testing.T) {
		t.Setenv(passwordleak.EnvMode, passwordleak.ModeOffline)
		t.Setenv(passwordleak.EnvTimeoutMS, "not-a-number")
		if _, err := passwordleak.FromEnv(); err == nil {
			t.Fatal("expected error for malformed timeout")
		}
	})
}
