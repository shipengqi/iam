package migrate

import (
	"context"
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
}

// Step is one owned unit of work handed to a Ports adapter.
type Step struct {
	Migration Migration
	File      string
	Guard     string
	SQL       string
}

// Ports are the side effects a caller must provide. The CLI adapter implements
// them by shelling out to psql/mysql; tests provide in-memory fakes.
type Ports interface {
	Applied(ctx context.Context, version Version) (bool, error)
	Apply(ctx context.Context, step Step) error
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

// Run applies pending steps in order and skips recorded versions. Idempotency
// and ordering live here, not in the five callers.
func Run(ctx context.Context, cfg Config, ports Ports) (Result, error) {
	var result Result
	if ports == nil {
		return result, fmt.Errorf("migrate: nil ports")
	}
	steps, err := Plan(cfg)
	if err != nil {
		return result, err
	}
	for _, step := range steps {
		version := step.Migration.Version
		applied, err := ports.Applied(ctx, version)
		if err != nil {
			return result, fmt.Errorf("check version %s: %w", version, err)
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

// PlanLines renders the user-facing log lines used by migrate.sh and the
// verify scripts: "apply 000023_f2_delivery_receipts" / "skip 000016_...".
func PlanLines(steps []Step, applied map[Version]bool, skipLabel string) []string {
	if skipLabel == "" {
		skipLabel = "skip"
	}
	lines := make([]string, 0, len(steps))
	for _, step := range steps {
		if applied[step.Migration.Version] {
			lines = append(lines, skipLabel+" "+step.Migration.Name)
			continue
		}
		lines = append(lines, "apply "+step.Migration.Name)
	}
	return lines
}
