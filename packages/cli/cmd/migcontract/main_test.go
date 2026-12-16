package main

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", ".."))
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdout
	os.Stdout = writer
	defer func() { os.Stdout = original }()
	fn()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestCLIRunUsesPorts exercises the whole adapter against a fake DB command:
// no DSN and no real client, but the lock session, ordered plan, guards and
// recording path run end to end.
func TestCLIRunUsesPorts(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "applied")
	lock := filepath.Join(dir, "lock")
	fake := filepath.Join(dir, "fake-db.sh")
	script := `#!/usr/bin/env bash
set -euo pipefail
marker='__iam_migrate_sync__'
buffer=''
flush() {
  local sql="$1" version
  [[ -n "${sql//[[:space:]]/}" ]] || return 0
  case "$sql" in
    "CREATE TABLE IF NOT EXISTS schema_migrations"*) : > "$FAKE_STATE"; return 0 ;;
    *pg_try_advisory_lock*)
      if [[ -e "$FAKE_LOCK" ]]; then echo f; else : > "$FAKE_LOCK"; echo t; fi
      return 0 ;;
    *pg_advisory_unlock*)
      rm -f "$FAKE_LOCK"; echo t; return 0 ;;
  esac
  version=$(printf '%s' "$sql" | grep -oE "'[0-9]{6}'" | sed -n '1p' | tr -d "'" || true)
  case "$sql" in
    *"SELECT COUNT"*)
      if [[ -n "$version" ]] && grep -qx "$version" "$FAKE_STATE" 2>/dev/null; then echo 1; else echo 0; fi ;;
    *)
      [[ -z "$version" ]] || printf '%s\n' "$version" >> "$FAKE_STATE" ;;
  esac
}
while IFS= read -r line || [[ -n "$line" ]]; do
  if [[ "$line" == "SELECT '$marker';" ]]; then
    flush "$buffer"; printf '%s\n' "$marker"; buffer=''
  else
    buffer+="$line"$'\n'
  fi
done
flush "$buffer"
`
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	// The adapter runs --exec through bash -c. Windows paths must be slash-separated
	// and quoted, otherwise bash eats the backslashes as escapes.
	t.Setenv("FAKE_STATE", filepath.ToSlash(state))
	t.Setenv("FAKE_LOCK", filepath.ToSlash(lock))
	args := []string{
		"--root", filepath.Join(repoRoot(t), "migrations"),
		"--dialect", "postgres", "--max", "3",
		"--exec", "bash '" + filepath.ToSlash(fake) + "'", "--ensure-table",
	}
	out := captureStdout(t, func() {
		if err := runCmd(args); err != nil {
			t.Errorf("first run: %v", err)
		}
	})
	if strings.Count(out, "apply ") != 3 || strings.Contains(out, "skip ") {
		t.Fatalf("first run output = %q", out)
	}
	if _, err := os.Stat(lock); !os.IsNotExist(err) {
		t.Fatalf("migration lock was not released: %v", err)
	}
	second := append([]string{}, args[:len(args)-1]...) // drop --ensure-table, keep the recorded state
	out = captureStdout(t, func() {
		if err := runCmd(second); err != nil {
			t.Errorf("second run: %v", err)
		}
	})
	if strings.Count(out, "skip ") != 3 || strings.Contains(out, "apply ") {
		t.Fatalf("second run output = %q", out)
	}
}

// TestCLIRunRefusesWhileAnotherRunnerHoldsTheLock: a second deploy must wait
// for the advisory lock instead of applying the same versions concurrently.
func TestCLIRunRefusesWhileAnotherRunnerHoldsTheLock(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "fake-db.sh")
	script := `#!/usr/bin/env bash
set -euo pipefail
marker='__iam_migrate_sync__'
while IFS= read -r line; do
  if [[ "$line" == "SELECT '$marker';" ]]; then
    printf 'f\n%s\n' "$marker"
  fi
done
`
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--root", filepath.Join(repoRoot(t), "migrations"),
		"--dialect", "postgres", "--max", "1", "--lock-wait", "1ms",
		"--exec", "bash '" + filepath.ToSlash(fake) + "'",
	}
	err := runCmd(args)
	if err == nil || !strings.Contains(err.Error(), "migration lock still held") {
		t.Fatalf("err = %v, want a lock timeout", err)
	}
}

func TestCLIContractCommands(t *testing.T) {
	root := filepath.Join(repoRoot(t), "migrations")
	if err := checkCmd([]string{"--root", root}); err != nil {
		t.Fatalf("check: %v", err)
	}
	out := captureStdout(t, func() {
		if err := planCmd([]string{"--root", root, "--dialect", "mysql", "--max", "16"}); err != nil {
			t.Errorf("plan: %v", err)
		}
	})
	if strings.Count(out, "apply ") != 16 || !strings.Contains(out, "apply 000013_jwks_active_unique") {
		t.Fatalf("plan output = %q", out)
	}
	out = captureStdout(t, func() {
		if err := renderCmd([]string{"--dialect", "mysql", "--backfill", "audit-chain-head"}); err != nil {
			t.Errorf("render: %v", err)
		}
	})
	if strings.TrimSpace(out) != "ON DUPLICATE KEY UPDATE sequence = audit_chain_heads.sequence" {
		t.Fatalf("rendered conflict = %q", out)
	}
	out = captureStdout(t, func() {
		if err := renderCmd([]string{"--dialect", "postgres", "--backfill", "audit-chain-head"}); err != nil {
			t.Errorf("render: %v", err)
		}
	})
	if strings.TrimSpace(out) != "ON CONFLICT (tenant_id) DO NOTHING" {
		t.Fatalf("rendered conflict = %q", out)
	}
}

func TestCLIPlanSkipsBlankAppliedLines(t *testing.T) {
	dir := t.TempDir()
	applied := filepath.Join(dir, "applied.txt")
	if err := os.WriteFile(applied, []byte("\n000001\n  \n\t\n000002\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(repoRoot(t), "migrations")
	out := captureStdout(t, func() {
		if err := planCmd([]string{
			"--root", root, "--dialect", "postgres", "--max", "3", "--applied", applied,
		}); err != nil {
			t.Errorf("plan: %v", err)
		}
	})
	if strings.Count(out, "skip ") != 2 {
		t.Fatalf("skip count wrong: %q", out)
	}
	if strings.Count(out, "apply ") != 1 {
		t.Fatalf("apply count wrong: %q", out)
	}
}
