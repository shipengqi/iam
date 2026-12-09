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
// no DSN and no real client, but the ordered plan, guards and recording path
// run end to end.
func TestCLIRunUsesPorts(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "applied")
	fake := filepath.Join(dir, "fake-db.sh")
	script := `#!/usr/bin/env bash
set -euo pipefail
sql="$(cat)"
if [[ "$sql" == CREATE\ TABLE* ]]; then : > "$FAKE_STATE"; exit 0; fi
version=$(printf '%s' "$sql" | grep -oE "'[0-9]{6}'" | sed -n '1p' | tr -d "'")
if [[ "$sql" == SELECT\ COUNT* ]]; then
  if [[ -n "$version" ]] && grep -qx "$version" "$FAKE_STATE"; then echo 1; else echo 0; fi
else
  [[ -z "$version" ]] || echo "$version" >> "$FAKE_STATE"
fi
`
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	// The adapter runs --exec through bash -c. Windows paths must be slash-separated
	// and quoted, otherwise bash eats the backslashes as escapes.
	t.Setenv("FAKE_STATE", filepath.ToSlash(state))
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
	if strings.TrimSpace(out) != "ON DUPLICATE KEY UPDATE tenant_id = tenant_id" {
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
