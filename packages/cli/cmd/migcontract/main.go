// Command migcontract is the thin adapter that lets migrate.sh and the verify
// scripts call the shared platform/migrate module. It never opens a DB itself;
// all side effects go through the --exec shell command supplied by the caller.
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/iam-platform/iam/packages/go/platform/migrate"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "migcontract:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: migcontract <plan|check|render|run> [flags]")
	}
	switch args[0] {
	case "plan":
		return planCmd(args[1:])
	case "check":
		return checkCmd(args[1:])
	case "render":
		return renderCmd(args[1:])
	case "run":
		return runCmd(args[1:])
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

// rootFlag is shared by all subcommands that read migration artifacts.
func rootFlag(fs *flag.FlagSet) *string {
	return fs.String("root", "migrations", "migration directory containing postgres/ and mysql/")
}

// planConfig registers flags and returns a resolver that reads them after Parse.
func planConfig(fs *flag.FlagSet, root *string) func() *migrate.Config {
	dialect := fs.String("dialect", "", "postgres or mysql")
	maxVersion := fs.Int("max", 0, "upper bound version (0 = all)")
	baselineExclude := fs.Int("baseline-exclude", 0, "version to skip in a baseline phase")
	return func() *migrate.Config {
		return &migrate.Config{
			Root:            *root,
			MaxVersion:      migrate.Version(*maxVersion),
			BaselineExclude: migrate.Version(*baselineExclude),
			Dialect:         migrate.Dialect(*dialect),
		}
	}
}

func planCmd(args []string) error {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	root := rootFlag(fs)
	resolve := planConfig(fs, root)
	appliedFile := fs.String("applied", "", "file with one applied version per line")
	skipLabel := fs.String("skip-label", "skip", "label for already-applied versions")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	cfg := resolve()
	cfg.Dialect = migrate.Dialect(strings.ToLower(string(cfg.Dialect)))
	if cfg.Dialect != migrate.Postgres && cfg.Dialect != migrate.MySQL {
		return fmt.Errorf("--dialect must be postgres or mysql")
	}
	steps, err := migrate.Plan(*cfg)
	if err != nil {
		return err
	}
	applied := map[migrate.Version]bool{}
	if *appliedFile != "" {
		file, err := os.Open(*appliedFile)
		if err != nil {
			return err
		}
		defer file.Close()
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			version, err := migrate.ParseVersion(strings.TrimSpace(scanner.Text()) + "_x")
			if err != nil {
				return err
			}
			applied[version] = true
		}
		if err := scanner.Err(); err != nil {
			return err
		}
	}
	for _, line := range migrate.PlanLines(steps, applied, *skipLabel) {
		fmt.Println(line)
	}
	return nil
}

func checkCmd(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	root := rootFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	return migrate.Check(*root)
}

func renderCmd(args []string) error {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	root := rootFlag(fs)
	dialect := fs.String("dialect", "", "postgres or mysql")
	version := fs.String("version", "", "six-digit version, e.g. 000023")
	backfill := fs.String("backfill", "", "render the conflict clause for a declared backfill")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	d, err := migrate.ParseDialect(*dialect)
	if err != nil {
		return err
	}
	if *backfill != "" {
		if *backfill != string(migrate.AuditChainHead) {
			return fmt.Errorf("unknown backfill %q", *backfill)
		}
		policy := migrate.PreserveExisting
		for _, m := range migrate.Declared().Migrations {
			if m.Recovery.Backfill == migrate.BackfillKind(*backfill) {
				policy = m.Recovery.Conflict
			}
		}
		clause, err := migrate.ConflictSQL(d, policy)
		if err != nil {
			return err
		}
		fmt.Println(clause)
		return nil
	}
	if *version == "" {
		return errors.New("--version or --backfill is required")
	}
	v, err := migrate.ParseVersion(*version + "_x")
	if err != nil {
		return err
	}
	steps, err := migrate.Plan(migrate.Config{Root: *root, Dialect: d})
	if err != nil {
		return err
	}
	for _, step := range steps {
		if step.Migration.Version == v {
			fmt.Print(step.SQL)
			return nil
		}
	}
	return fmt.Errorf("version %s is not declared for %s", v, d)
}

func runCmd(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	root := rootFlag(fs)
	resolve := planConfig(fs, root)
	execCmd := fs.String("exec", "", "shell command receiving SQL on stdin")
	ensureTable := fs.Bool("ensure-table", false, "create schema_migrations before planning")
	skipLabel := fs.String("skip-label", "skip", "label for already-applied versions")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	cfg := resolve()
	dialect, err := migrate.ParseDialect(string(cfg.Dialect))
	if err != nil {
		return err
	}
	cfg.Dialect = dialect
	if *execCmd == "" {
		return errors.New("--exec is required")
	}
	ctx := context.Background()
	ports := shellPorts{exec: *execCmd}
	if *ensureTable {
		sql, err := migrate.EnsureTable(dialect)
		if err != nil {
			return err
		}
		if err := ports.execSQL(ctx, sql); err != nil {
			return err
		}
	}
	steps, err := migrate.Plan(*cfg)
	if err != nil {
		return err
	}
	cache := map[migrate.Version]bool{}
	for _, step := range steps {
		applied, err := ports.Applied(ctx, step.Migration.Version)
		if err != nil {
			return err
		}
		cache[step.Migration.Version] = applied
	}
	for _, line := range migrate.PlanLines(steps, cache, *skipLabel) {
		fmt.Println(line)
	}
	_, err = migrate.Run(ctx, *cfg, cachedPorts{inner: ports, applied: cache})
	return err
}

// shellPorts implements migrate.Ports with the caller's psql/mysql command. The
// command is trusted script configuration, never end-user input.
type shellPorts struct{ exec string }

func (p shellPorts) Applied(ctx context.Context, version migrate.Version) (bool, error) {
	out, err := p.query(ctx, migrate.GuardQuery(version))
	if err != nil {
		return false, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		return false, fmt.Errorf("guard query returned %q: %w", out, err)
	}
	return n == 1, nil
}

func (p shellPorts) Apply(ctx context.Context, step migrate.Step) error {
	return p.execSQL(ctx, step.SQL)
}

func (p shellPorts) query(ctx context.Context, sql string) (string, error) {
	cmd := exec.CommandContext(ctx, "bash", "-c", p.exec)
	cmd.Stdin = strings.NewReader(sql)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return out.String(), nil
}

func (p shellPorts) execSQL(ctx context.Context, sql string) error {
	cmd := exec.CommandContext(ctx, "bash", "-c", p.exec)
	cmd.Stdin = strings.NewReader(sql)
	cmd.Stdout = io.Discard
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// cachedPorts avoids a second guard query after runCmd has logged the plan.
type cachedPorts struct {
	inner   migrate.Ports
	applied map[migrate.Version]bool
}

func (p cachedPorts) Applied(_ context.Context, version migrate.Version) (bool, error) {
	return p.applied[version], nil
}

func (p cachedPorts) Apply(ctx context.Context, step migrate.Step) error {
	return p.inner.Apply(ctx, step)
}
