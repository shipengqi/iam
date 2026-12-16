// Command migcontract is the thin adapter that lets migrate.sh and the verify
// scripts call the shared platform/migrate module. It never opens a DB itself;
// all side effects go through the --exec shell command supplied by the caller.
// Exclusion comes from one long-lived session holding the DB advisory lock.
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
	"time"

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
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			version, err := migrate.ParseVersion(line + "_x")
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
	lockWait := fs.Duration("lock-wait", 2*time.Minute, "how long to wait for another runner's migration lock")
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
	cfg.EnsureLedger = *ensureTable
	if *execCmd == "" {
		return errors.New("--exec is required")
	}
	ports := &shellPorts{exec: *execCmd, dialect: dialect, skipLabel: *skipLabel, lockWait: *lockWait}
	_, err = migrate.Run(context.Background(), *cfg, ports)
	return err
}

// shellPorts implements migrate.Ports with the caller's psql/mysql command. The
// command is trusted script configuration, never end-user input.
type shellPorts struct {
	exec      string
	dialect   migrate.Dialect
	skipLabel string
	lockWait  time.Duration
}

// Report prints each step as the run decides it; Run owns the decision.
func (p *shellPorts) Report(step migrate.Step, applied bool) {
	fmt.Println(migrate.StepLine(step, applied, p.skipLabel))
}

func (p *shellPorts) Exec(ctx context.Context, statement string) error {
	return p.execSQL(ctx, statement)
}

func (p *shellPorts) Applied(ctx context.Context, version migrate.Version) (bool, error) {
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

func (p *shellPorts) Apply(ctx context.Context, step migrate.Step) error {
	return p.execSQL(ctx, step.SQL)
}

// Lock holds one client session open for the whole run: PostgreSQL and MySQL
// both release an advisory lock when the session that took it ends, so the
// per-statement connections used by Applied/Apply cannot carry the lock.
func (p *shellPorts) Lock(ctx context.Context) (migrate.Release, error) {
	try, held, err := migrate.LockStatement(p.dialect)
	if err != nil {
		return nil, err
	}
	unlock, err := migrate.UnlockStatement(p.dialect)
	if err != nil {
		return nil, err
	}
	session, err := startSession(ctx, p.exec)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(p.lockWait)
	announced := false
	for {
		out, err := session.exec(try)
		if err != nil {
			_ = session.close()
			return nil, err
		}
		if strings.TrimSpace(out) == held {
			return func() error {
				_, unlockErr := session.exec(unlock)
				return errors.Join(unlockErr, session.close())
			}, nil
		}
		if !announced {
			fmt.Fprintln(os.Stderr, "migcontract: waiting for another runner's migration lock")
			announced = true
		}
		if time.Now().After(deadline) {
			_ = session.close()
			return nil, fmt.Errorf("migration lock still held after %s", p.lockWait)
		}
		time.Sleep(lockPollInterval)
	}
}

func (p *shellPorts) query(ctx context.Context, sql string) (string, error) {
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

func (p *shellPorts) execSQL(ctx context.Context, sql string) error {
	cmd := exec.CommandContext(ctx, "bash", "-c", p.exec)
	cmd.Stdin = strings.NewReader(sql)
	cmd.Stdout = io.Discard
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

const (
	// syncMarker closes one statement in the long-lived client session; both
	// psql -At and mysql -N -B print a selected value verbatim.
	syncMarker       = "__iam_migrate_sync__"
	lockPollInterval = 500 * time.Millisecond
	sessionExitWait  = 5 * time.Second
	// sessionReplyWait bounds one statement/reply round trip. A client that
	// buffers its output (mysql needs --unbuffered) would otherwise hang the
	// deploy instead of reporting a usable error.
	sessionReplyWait = 30 * time.Second
)

// lockSession is the client process that holds the migration advisory lock.
type lockSession struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
}

func startSession(ctx context.Context, command string) (*lockSession, error) {
	cmd := exec.CommandContext(ctx, "bash", "-c", command)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &lockSession{cmd: cmd, stdin: stdin, stdout: bufio.NewReader(stdout)}, nil
}

// exec runs one statement and returns its result rows. The marker row closes
// the response, so a void statement and a value statement read the same way.
func (s *lockSession) exec(statement string) (string, error) {
	if _, err := fmt.Fprintf(s.stdin, "%s\nSELECT '%s';\n", strings.TrimSpace(statement), syncMarker); err != nil {
		return "", fmt.Errorf("migration lock session: %w", err)
	}
	rows, err := s.readResponse()
	if err != nil {
		return "", err
	}
	return strings.Join(rows, "\n"), nil
}

// readResponse reads rows until the marker row, bounded so a silent client
// cannot hang the run.
func (s *lockSession) readResponse() ([]string, error) {
	type reply struct {
		rows []string
		err  error
	}
	done := make(chan reply, 1)
	go func() {
		var rows []string
		for {
			line, err := s.stdout.ReadString('\n')
			if err != nil {
				done <- reply{err: err}
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if line == syncMarker {
				done <- reply{rows: rows}
				return
			}
			rows = append(rows, line)
		}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			return nil, fmt.Errorf("migration lock session ended: %w", r.err)
		}
		return r.rows, nil
	case <-time.After(sessionReplyWait):
		return nil, fmt.Errorf("no reply from the migration lock session within %s (for MySQL, add --unbuffered to --exec)", sessionReplyWait)
	}
}

// close ends the session, which releases a lock it still holds. The process is
// killed if it does not exit on its own so shutdown stays bounded.
func (s *lockSession) close() error {
	_ = s.stdin.Close()
	done := make(chan error, 1)
	go func() { done <- s.cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(sessionExitWait):
		if s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
		}
		return <-done
	}
}
