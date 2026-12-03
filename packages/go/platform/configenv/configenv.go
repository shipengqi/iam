// Package configenv is the single environment adapter shared by process
// configuration modules. It owns parsing and error shape, not process-specific
// keys: every missing or malformed value fails at startup with the key name.
package configenv

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Defaults that must agree across processes. They live here so a change to a
// shared runtime contract cannot silently drift between composition roots.
const (
	DefaultDBDriver  = "postgres"
	DefaultDBDSN     = "postgres://iam:iam_dev@localhost:5432/iam?sslmode=disable"
	DefaultMQDriver  = "memory"
	DefaultRedisAddr = "localhost:6379"
	DefaultSMTPPort  = 587
	DefaultSMTPFrom  = "noreply@localhost"
	DefaultGRPCTarget = "localhost:18090"
)

func String(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func Bool(key string, fallback bool) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%s: invalid boolean %q: %w", key, raw, err)
	}
	return parsed, nil
}

// Int returns a parsed integer. A malformed value is an error, never a default:
// silent fallback turns a typo into a running process with the wrong policy.
func Int(key string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s: invalid integer %q: %w", key, raw, err)
	}
	return parsed, nil
}

func PositiveInt(key string, fallback int) (int, error) {
	value, err := Int(key, fallback)
	if err != nil {
		return 0, err
	}
	if value <= 0 {
		return 0, fmt.Errorf("%s: must be positive, got %d", key, value)
	}
	return value, nil
}

func Duration(key string, fallback time.Duration, unit time.Duration) (time.Duration, error) {
	value, err := Int(key, int(fallback/unit))
	if err != nil {
		return 0, err
	}
	if value <= 0 {
		return 0, fmt.Errorf("%s: must be positive, got %d", key, value)
	}
	return time.Duration(value) * unit, nil
}

func Required(key string) (string, error) {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return "", fmt.Errorf("%s is required", key)
	}
	return value, nil
}

// ErrInvalidValue allows callers to classify configuration errors uniformly.
var ErrInvalidValue = errors.New("invalid configuration value")
