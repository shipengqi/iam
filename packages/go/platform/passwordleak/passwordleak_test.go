package passwordleak_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/passwordleak"
)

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

func TestHIBPQueriesOnlyFiveHexPrefix(t *testing.T) {
	password := "unique-password-for-hibp"
	full := domain.SHA1Hex(password)
	var seenPath, seenKey, seenUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		seenKey = r.Header.Get("hibp-api-key")
		seenUA = r.Header.Get("User-Agent")
		if !strings.HasSuffix(r.URL.Path, "/"+full[:5]) {
			t.Errorf("path %q must carry only 5-char prefix", r.URL.Path)
		}
		if strings.Contains(r.URL.Path, full) {
			t.Error("full SHA-1 leaked to remote")
		}
		w.Write([]byte(strings.ToUpper(full[5:]) + ":3\r\nOTHER:1\r\n"))
	}))
	defer srv.Close()

	c, err := passwordleak.New(passwordleak.Config{Mode: "hibp", APIKey: "secret", BaseURL: srv.URL, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	leaked, err := c.Check(context.Background(), password)
	if err != nil || !leaked {
		t.Fatalf("hibp leaked = %v, %v", leaked, err)
	}
	if seenKey != "secret" || !strings.Contains(seenUA, "iam-passwordleak") {
		t.Fatalf("headers: key=%q ua=%q", seenKey, seenUA)
	}
	if seenPath == "" {
		t.Fatal("remote was not queried")
	}
}

func TestHIBPUnavailableDoesNotFallBackToNotLeaked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	c, err := passwordleak.New(passwordleak.Config{Mode: "hibp", APIKey: "secret", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	leaked, err := c.Check(context.Background(), "unique-password-for-hibp")
	if !errors.Is(err, passwordleak.ErrUnavailable) || leaked {
		t.Fatalf("remote failure = %v, %v", leaked, err)
	}
	// 离线命中仍可在远端故障时被拒绝，不依赖网络。
	leaked, err = c.Check(context.Background(), "123456")
	if err != nil || !leaked {
		t.Fatalf("offline hit = %v, %v", leaked, err)
	}
}

func TestConfigValidationFailsAtConstruction(t *testing.T) {
	cases := []passwordleak.Config{
		{Mode: "weird"},
		{Mode: "hibp"},
		{Mode: "hibp", APIKey: "k", BaseURL: "not a url"},
	}
	for _, cfg := range cases {
		if _, err := passwordleak.New(cfg); err == nil {
			t.Errorf("expected config error for %+v", cfg)
		}
	}
}
