package migrate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Config selects an ordered plan for one dialect. MaxVersion and
// BaselineExclude replace the independent truncations previously hard-coded in
// each verify script (000016/000017/000018/000019).
type Config struct {
	// Root is the migrations directory containing postgres/ and mysql/.
	Root    string
	Dialect Dialect
	// MaxVersion, when positive, limits the plan to versions <= MaxVersion.
	MaxVersion Version
	// BaselineExclude, when positive, removes exactly this version from a
	// baseline phase (the version that introduces the invariant under test).
	BaselineExclude Version
	// Declaration overrides the built-in declaration in tests; zero uses Declared().
	Declaration Declaration
	// EnsureLedger creates schema_migrations before applying. Run does this
	// after taking the advisory lock, so concurrent first runs cannot race on
	// the ledger DDL.
	EnsureLedger bool
}

// Step is one owned unit of work handed to a Ports adapter.
type Step struct {
	Migration Migration
	File      string
	Guard     string
	SQL       string
}

// Release drops the migration advisory lock and the session that held it.
type Release func() error

// Ports are the side effects a caller must provide. The CLI adapter implements
// them by shelling out to psql/mysql; tests provide in-memory fakes.
type Ports interface {
	// Lock takes the database's migration advisory lock and returns its
	// release. Run holds it for the whole plan, so two runners can neither
	// trust a stale ledger nor apply the same version concurrently.
	Lock(ctx context.Context) (Release, error)
	// Exec runs one module-owned statement, currently the ledger DDL.
	Exec(ctx context.Context, statement string) error
	// Applied reports whether version is already recorded. Run calls it while
	// holding the lock, immediately before Apply.
	Applied(ctx context.Context, version Version) (bool, error)
	// Apply executes one rendered step.
	Apply(ctx context.Context, step Step) error
}

// Reporter, when Ports also implements it, receives one line per step at the
// moment Run decides it, so operators see the decision the run actually took.
type Reporter interface {
	Report(step Step, applied bool)
}

// Result reports what a Run did, in plan order.
type Result struct {
	Applied []Version
	Skipped []Version
}

// Plan renders the ordered, filtered steps for cfg. It never touches a DB.
func Plan(cfg Config) ([]Step, error) {
	dialect, err := ParseDialect(string(cfg.Dialect))
	if err != nil {
		return nil, err
	}
	cfg.Dialect = dialect
	decl := cfg.Declaration
	if len(decl.Migrations) == 0 {
		decl = Declared()
	}
	dir := filepath.Join(cfg.Root, string(dialect))
	steps := make([]Step, 0, len(decl.Migrations))
	for _, m := range decl.ForDialect(dialect) {
		if cfg.MaxVersion > 0 && m.Version > cfg.MaxVersion {
			continue
		}
		if cfg.BaselineExclude > 0 && m.Version == cfg.BaselineExclude {
			continue
		}
		file := filepath.Join(dir, m.Name+".up.sql")
		body, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", m.Name, err)
		}
		sql, err := RenderSQL(dialect, m.Version, string(body))
		if err != nil {
			return nil, err
		}
		steps = append(steps, Step{
			Migration: m,
			File:      file,
			Guard:     GuardQuery(m.Version),
			SQL:       sql,
		})
	}
	return steps, nil
}

// Run applies pending steps in order and skips recorded versions. Idempotency,
// ordering and exclusion live here, not in the five callers: the plan runs
// under one held advisory lock and every version is re-read inside that lock
// right before it is applied.
func Run(ctx context.Context, cfg Config, ports Ports) (result Result, runErr error) {
	if ports == nil {
		return result, fmt.Errorf("migrate: nil ports")
	}
	dialect, err := ParseDialect(string(cfg.Dialect))
	if err != nil {
		return result, err
	}
	cfg.Dialect = dialect
	steps, err := Plan(cfg)
	if err != nil {
		return result, err
	}
	release, err := ports.Lock(ctx)
	if err != nil {
		return result, fmt.Errorf("acquire migration lock: %w", err)
	}
	defer func() {
		if err := release(); err != nil {
			runErr = errors.Join(runErr, fmt.Errorf("release migration lock: %w", err))
		}
	}()
	if cfg.EnsureLedger {
		ledger, err := EnsureTable(dialect)
		if err != nil {
			return result, err
		}
		if err := ports.Exec(ctx, ledger); err != nil {
			return result, fmt.Errorf("create schema_migrations: %w", err)
		}
	}
	reporter, _ := ports.(Reporter)
	for _, step := range steps {
		version := step.Migration.Version
		applied, err := ports.Applied(ctx, version)
		if err != nil {
			return result, fmt.Errorf("check version %s: %w", version, err)
		}
		if reporter != nil {
			reporter.Report(step, applied)
		}
		if applied {
			result.Skipped = append(result.Skipped, version)
			continue
		}
		if err := ports.Apply(ctx, step); err != nil {
			return result, fmt.Errorf("apply version %s: %w", version, err)
		}
		result.Applied = append(result.Applied, version)
	}
	return result, nil
}

// StepLine renders the user-facing log line for one planned step.
func StepLine(step Step, applied bool, skipLabel string) string {
	if skipLabel == "" {
		skipLabel = "skip"
	}
	if applied {
		return skipLabel + " " + step.Migration.Name
	}
	return "apply " + step.Migration.Name
}

// PlanLines renders the user-facing log lines used by migrate.sh and the
// verify scripts: "apply 000023_f2_delivery_receipts" / "skip 000016_...".
func PlanLines(steps []Step, applied map[Version]bool, skipLabel string) []string {
	lines := make([]string, 0, len(steps))
	for _, step := range steps {
		lines = append(lines, StepLine(step, applied[step.Migration.Version], skipLabel))
	}
	return lines
}
