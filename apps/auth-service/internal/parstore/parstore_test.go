package parstore_test

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/parstore"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func store(ttl time.Duration) parstore.Store {
	return parstore.NewWithTTL(
		onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts), ttl)
}

func record() parstore.Record {
	return parstore.Record{
		TenantID: "t1", ClientID: "app",
		Params: url.Values{
			"client_id": {"app"}, "redirect_uri": {"https://app.example/cb"},
			"scope": {"openid"}, "state": {"s1"},
		},
	}
}

func TestPushThenTakeIsSingleUse(t *testing.T) {
	ctx := context.Background()
	s := store(time.Minute)

	uri, err := s.Push(ctx, record())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(uri, parstore.RequestURIPrefix) {
		t.Fatalf("request_uri = %q, want urn prefix", uri)
	}
	rec, err := s.Take(ctx, uri)
	if err != nil {
		t.Fatal(err)
	}
	if rec.TenantID != "t1" || rec.ClientID != "app" || rec.Params.Get("state") != "s1" {
		t.Fatalf("record = %+v", rec)
	}
	if _, err := s.Take(ctx, uri); err != parstore.ErrInvalidRequestURI {
		t.Fatalf("second take err = %v, want ErrInvalidRequestURI", err)
	}
}

func TestTakeRejectsUnknownAndMalformed(t *testing.T) {
	ctx := context.Background()
	s := store(time.Minute)
	for _, uri := range []string{"", "opaque", parstore.RequestURIPrefix, parstore.RequestURIPrefix + "unknown"} {
		if _, err := s.Take(ctx, uri); err != parstore.ErrInvalidRequestURI {
			t.Fatalf("take %q err = %v, want ErrInvalidRequestURI", uri, err)
		}
	}
}

func TestExpiredRequestURIFails(t *testing.T) {
	ctx := context.Background()
	s := store(10 * time.Millisecond)
	uri, err := s.Push(ctx, record())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := s.Take(ctx, uri); err != parstore.ErrInvalidRequestURI {
		t.Fatalf("expired take err = %v, want ErrInvalidRequestURI", err)
	}
}

func TestBackendFailureIsUnavailableNotNotFound(t *testing.T) {
	ctx := context.Background()
	s := parstore.New(onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts))
	uri, err := s.Push(ctx, record())
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Take(ctx, uri)
	if err == nil || err == parstore.ErrInvalidRequestURI {
		t.Fatalf("conflict err = %v, want 503 APIError", err)
	}
	apiErr, ok := err.(*response.APIError)
	if !ok || apiErr.Code != response.CodeStateUnavailable {
		t.Fatalf("err = %#v, want STATE_UNAVAILABLE", err)
	}
}

func TestPushRequiresTenantAndClient(t *testing.T) {
	ctx := context.Background()
	s := store(time.Minute)
	if _, err := s.Push(ctx, parstore.Record{ClientID: "app"}); err == nil {
		t.Fatal("missing tenant must fail")
	}
	if _, err := s.Push(ctx, parstore.Record{TenantID: "t1"}); err == nil {
		t.Fatal("missing client must fail")
	}
}
