package configenv_test

import (
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/configenv"
)

func TestSharedDefaultsAreSingleValued(t *testing.T) {
	if configenv.DefaultDBDSN != "postgres://iam:iam_dev@localhost:5432/iam?sslmode=disable" {
		t.Fatalf("DB_DSN default drifted: %q", configenv.DefaultDBDSN)
	}
	if configenv.DefaultSMTPFrom != "noreply@localhost" {
		t.Fatalf("SMTP_FROM default drifted: %q", configenv.DefaultSMTPFrom)
	}
}

func TestIntFailsClosedOnMalformedValue(t *testing.T) {
	t.Setenv("TEST_INT_KEY", "abc")
	if _, err := configenv.Int("TEST_INT_KEY", 587); err == nil || !strings.Contains(err.Error(), "TEST_INT_KEY") {
		t.Fatalf("malformed integer must name the key, got %v", err)
	}
	t.Setenv("TEST_INT_KEY", "0")
	if _, err := configenv.PositiveInt("TEST_INT_KEY", 587); err == nil {
		t.Fatal("non-positive integer must fail startup")
	}
	t.Setenv("TEST_INT_KEY", "1500")
	d, err := configenv.Duration("TEST_INT_KEY", time.Second, time.Millisecond)
	if err != nil || d != 1500*time.Millisecond {
		t.Fatalf("duration = %v, err = %v", d, err)
	}
}
