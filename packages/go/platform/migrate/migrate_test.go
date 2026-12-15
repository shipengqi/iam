package migrate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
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

func TestOrderedPlanningAndNumbering(t *testing.T) {
	root := filepath.Join(repoRoot(t), "migrations")
	for _, tc := range []struct {
		dialect Dialect
		count   int
		has13   bool
	}{
		{Postgres, 39, false},
		{MySQL, 40, true},
	} {
		steps, err := Plan(Config{Root: root, Dialect: tc.dialect})
		if err != nil {
			t.Fatalf("%s: plan: %v", tc.dialect, err)
		}
		if len(steps) != tc.count {
			t.Fatalf("%s: got %d steps, want %d", tc.dialect, len(steps), tc.count)
		}
		has13 := false
		for i, step := range steps {
			if i > 0 && steps[i-1].Migration.Version >= step.Migration.Version {
				t.Fatalf("%s: versions not ascending at %d", tc.dialect, i)
			}
			if step.Migration.Version == 13 {
				has13 = true
			}
		}
		if has13 != tc.has13 {
			t.Fatalf("%s: version 13 present = %v, want %v", tc.dialect, has13, tc.has13)
		}
		if steps[len(steps)-1].Migration.Version != 40 {
			t.Fatalf("%s: plan stops at %s, want 000040", tc.dialect, steps[len(steps)-1].Migration.Version)
		}
	}

	// Verify-script truncations are parameters of one module, not five loops.
	steps, err := Plan(Config{Root: root, Dialect: MySQL, MaxVersion: 16})
	if err != nil || len(steps) != 16 { // 000001..000016, including mysql-only 000013
		t.Fatalf("max=16: len=%d err=%v", len(steps), err)
	}
	steps, err = Plan(Config{Root: root, Dialect: MySQL, MaxVersion: 16, BaselineExclude: 16})
	if err != nil || len(steps) != 15 {
		t.Fatalf("baseline max=16 exclude=16: len=%d err=%v", len(steps), err)
	}
	steps, err = Plan(Config{Root: root, Dialect: MySQL, BaselineExclude: 19})
	if err != nil || len(steps) != 39 { // 40 mysql versions minus 000019
		t.Fatalf("exclude=19: len=%d err=%v", len(steps), err)
	}

	decl := Declared()
	if len(decl.Numbering) != 1 || decl.Numbering[0].Dialect != MySQL ||
		decl.Numbering[0].Version != 13 || decl.Numbering[0].EquivalentVersion != 12 ||
		decl.Numbering[0].EquivalentDialect != Postgres {
		t.Fatalf("000012/000013 mapping is not declared: %+v", decl.Numbering)
	}
	if !strings.Contains(decl.Numbering[0].Note, "never") {
		t.Fatal("numbering note must forbid renumbering")
	}
}

type fakePorts struct {
	applied      map[Version]bool
	appliedCalls []Version
	applyCalls   []Version
	events       []string
	locked       bool
	releaseErr   error
	afterApply   func(Step)
}

func (p *fakePorts) Lock(_ context.Context) (Release, error) {
	p.locked = true
	p.events = append(p.events, "lock")
	return func() error {
		if !p.locked {
			return fmt.Errorf("released twice")
		}
		p.locked = false
		p.events = append(p.events, "unlock")
		return p.releaseErr
	}, nil
}

func (p *fakePorts) Exec(_ context.Context, statement string) error {
	if !p.locked {
		return fmt.Errorf("ledger DDL ran outside the migration lock")
	}
	if !strings.Contains(statement, "schema_migrations") {
		return fmt.Errorf("unexpected ledger statement %q", statement)
	}
	p.events = append(p.events, "ledger")
	return nil
}

func (p *fakePorts) Applied(_ context.Context, version Version) (bool, error) {
	if !p.locked {
		return false, fmt.Errorf("applied check for %s ran outside the migration lock", version)
	}
	p.events = append(p.events, "check "+version.String())
	p.appliedCalls = append(p.appliedCalls, version)
	return p.applied[version], nil
}

func (p *fakePorts) Apply(_ context.Context, step Step) error {
	if !p.locked {
		return fmt.Errorf("apply for %s ran outside the migration lock", step.Migration.Version)
	}
	p.events = append(p.events, "apply "+step.Migration.Version.String())
	p.applyCalls = append(p.applyCalls, step.Migration.Version)
	if !strings.Contains(step.Guard, step.Migration.Version.String()) {
		return fmt.Errorf("guard %q misses version %s", step.Guard, step.Migration.Version)
	}
	if p.afterApply != nil {
		p.afterApply(step)
	}
	return nil
}

func TestRunSkipsAppliedInOrder(t *testing.T) {
	cfg := Config{
		Root:       filepath.Join(repoRoot(t), "migrations"),
		Dialect:    Postgres,
		MaxVersion: 5,
	}
	ports := &fakePorts{applied: map[Version]bool{2: true, 4: true}}
	result, err := Run(context.Background(), cfg, ports)
	if err != nil {
		t.Fatal(err)
	}
	wantApplied := []Version{1, 3, 5}
	wantSkipped := []Version{2, 4}
	for i, v := range wantApplied {
		if i >= len(result.Applied) || result.Applied[i] != v {
			t.Fatalf("applied = %v, want %v", result.Applied, wantApplied)
		}
	}
	for i, v := range wantSkipped {
		if i >= len(result.Skipped) || result.Skipped[i] != v {
			t.Fatalf("skipped = %v, want %v", result.Skipped, wantSkipped)
		}
	}
	if len(ports.appliedCalls) != 5 || len(ports.applyCalls) != 3 {
		t.Fatalf("guard calls = %v, apply calls = %v", ports.appliedCalls, ports.applyCalls)
	}
	lines := PlanLines(mustPlan(t, cfg), map[Version]bool{2: true}, "skip applied migration")
	if lines[1] != "skip applied migration 000002_audit_event_id" {
		t.Fatalf("plan line = %q", lines[1])
	}
}

// TestRunRechecksEveryVersionUnderOneLock is the INFRA-10 regression: a plan
// cached before the lock (or before another runner commits) must never decide
// what gets applied. Every version is re-read inside the held lock, right
// before its own apply.
func TestRunRechecksEveryVersionUnderOneLock(t *testing.T) {
	cfg := Config{
		Root:         filepath.Join(repoRoot(t), "migrations"),
		Dialect:      Postgres,
		MaxVersion:   3,
		EnsureLedger: true,
	}
	ports := &fakePorts{applied: map[Version]bool{}}
	// Another runner records 000002 while this one is still applying 000001.
	ports.afterApply = func(step Step) {
		if step.Migration.Version == 1 {
			ports.applied[2] = true
		}
	}
	result, err := Run(context.Background(), cfg, ports)
	if err != nil {
		t.Fatal(err)
	}
	if want := []Version{1, 3}; !reflect.DeepEqual(result.Applied, want) {
		t.Fatalf("applied = %v, want %v", result.Applied, want)
	}
	if want := []Version{2}; !reflect.DeepEqual(result.Skipped, want) {
		t.Fatalf("skipped = %v, want %v", result.Skipped, want)
	}
	wantEvents := []string{
		"lock", "ledger",
		"check 000001", "apply 000001",
		"check 000002",
		"check 000003", "apply 000003",
		"unlock",
	}
	if !reflect.DeepEqual(ports.events, wantEvents) {
		t.Fatalf("events = %v, want %v", ports.events, wantEvents)
	}
}

func TestRunReportsReleaseFailure(t *testing.T) {
	cfg := Config{
		Root:       filepath.Join(repoRoot(t), "migrations"),
		Dialect:    Postgres,
		MaxVersion: 1,
	}
	ports := &fakePorts{applied: map[Version]bool{}, releaseErr: errors.New("session gone")}
	if _, err := Run(context.Background(), cfg, ports); err == nil ||
		!strings.Contains(err.Error(), "release migration lock") {
		t.Fatalf("err = %v, want a release failure", err)
	}
	if !reflect.DeepEqual(ports.applyCalls, []Version{1}) {
		t.Fatalf("apply calls = %v", ports.applyCalls)
	}
}

func mustPlan(t *testing.T, cfg Config) []Step {
	t.Helper()
	steps, err := Plan(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return steps
}

func TestBackfillConflictParity(t *testing.T) {
	root := filepath.Join(repoRoot(t), "migrations")
	decl := Declared()
	// The latest migration need not be the backfill one; find the declared owner.
	var backfillMigration *Migration
	for i := range decl.Migrations {
		if _, ok := decl.Migrations[i].Backfill(); ok {
			backfillMigration = &decl.Migrations[i]
		}
	}
	if backfillMigration == nil || backfillMigration.Version != 23 {
		t.Fatalf("backfill owner = %+v, want 000023", backfillMigration)
	}
	recovery, ok := backfillMigration.Backfill()
	if !ok || recovery.Backfill != AuditChainHead || recovery.Conflict != PreserveExisting {
		t.Fatalf("000023 recovery = %+v", recovery)
	}
	pgClause, err := ConflictSQL(Postgres, recovery.Conflict)
	if err != nil {
		t.Fatal(err)
	}
	myClause, err := ConflictSQL(MySQL, recovery.Conflict)
	if err != nil {
		t.Fatal(err)
	}
	if pgClause != "ON CONFLICT (tenant_id) DO NOTHING" {
		t.Fatalf("pg clause = %q", pgClause)
	}
	if strings.Contains(myClause, "VALUES(") || !strings.Contains(myClause, "ON DUPLICATE KEY UPDATE") {
		t.Fatalf("mysql clause advances the head: %q", myClause)
	}
	// The backfill SELECT exposes tenant_id too; an unqualified no-op assignment
	// fails with ERROR 1052 on MySQL 8.4. Self-assign the qualified target column.
	if !strings.Contains(myClause, "audit_chain_heads.sequence") {
		t.Fatalf("mysql clause must self-assign the qualified target column: %q", myClause)
	}
	if _, err := ConflictSQL(MySQL, AdvanceOverwrite); err == nil {
		t.Fatal("advance-overwrite must be rejected by the contract")
	}

	// Both artifacts must derive from the declared policy, not drift again.
	for _, tc := range []struct {
		dialect Dialect
		clause  string
	}{
		{Postgres, pgClause},
		{MySQL, myClause},
	} {
		data, err := os.ReadFile(filepath.Join(root, string(tc.dialect), "000023_f2_delivery_receipts.up.sql"))
		if err != nil {
			t.Fatal(err)
		}
		body := string(data)
		if !strings.Contains(body, tc.clause) {
			t.Fatalf("%s artifact missing derived clause %q", tc.dialect, tc.clause)
		}
		if tc.dialect == MySQL && strings.Contains(body, "VALUES(sequence)") {
			t.Fatal("mysql artifact still advances a stale chain head")
		}
	}
	if err := Check(root); err != nil {
		t.Fatalf("check: %v", err)
	}
}

func TestRenderedGuardsAndTransactions(t *testing.T) {
	if got := GuardQuery(23); got != "SELECT COUNT(*) FROM schema_migrations WHERE version='000023';" {
		t.Fatalf("guard = %q", got)
	}
	pg, err := RenderSQL(Postgres, 23, "SELECT 1;")
	if err != nil || !strings.HasPrefix(pg, "BEGIN;\n") || !strings.HasSuffix(pg, "COMMIT;\n") ||
		!strings.Contains(pg, "INSERT INTO schema_migrations(version) VALUES ('000023');") {
		t.Fatalf("pg render = %q err = %v", pg, err)
	}
	my, err := RenderSQL(MySQL, 23, "SELECT 1;")
	if err != nil || strings.Contains(my, "BEGIN;") ||
		!strings.Contains(my, "INSERT INTO schema_migrations(version) VALUES ('000023');") {
		t.Fatalf("mysql render = %q err = %v", my, err)
	}
	for _, dialect := range []Dialect{Postgres, MySQL} {
		table, err := EnsureTable(dialect)
		if err != nil || !strings.Contains(table, "schema_migrations") {
			t.Fatalf("ensure table %s: %q %v", dialect, table, err)
		}
	}
}

func TestScriptsCallSharedModule(t *testing.T) {
	root := repoRoot(t)
	scripts := []string{
		"deploy/docker/migrate.sh",
		"scripts/verify-b1-migrations.sh",
		"scripts/verify-b2-migrations.sh",
		"scripts/verify-b3-migrations.sh",
		"scripts/verify-c1-migrations.sh",
	}
	for _, rel := range scripts {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		body := string(data)
		if !strings.Contains(body, "MIGCONTRACT_BIN") || !strings.Contains(body, " run --root") {
			t.Fatalf("%s: no call into the shared module", rel)
		}
	}
	for _, rel := range scripts[1:] {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		body := string(data)
		if strings.Contains(body, "for file in") ||
			strings.Contains(body, "schema_migrations WHERE version='$version'") {
			t.Fatalf("%s: still owns its own apply loop", rel)
		}
	}
	// The lock session reads each reply before sending the next statement, so a
	// MySQL adapter must flush. Losing --unbuffered turns a deploy into a hang.
	for _, rel := range append(scripts, "deploy/docker/migrate.sh") {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			adapter := strings.Contains(line, "migration_exec=") || strings.Contains(line, "exec_cmd=")
			if adapter && strings.Contains(line, "mysql") && !strings.Contains(line, "--unbuffered") {
				t.Fatalf("%s: MySQL adapter must pass --unbuffered: %s", rel, line)
			}
		}
	}
}
