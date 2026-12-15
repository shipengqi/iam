package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/schema"
)

func clearPoolEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		EnvMaxOpenConns,
		EnvMaxIdleConns,
		EnvConnMaxLifetimeSeconds,
		EnvConnMaxIdleTimeSeconds,
	} {
		t.Setenv(key, "")
	}
}

func TestPoolConfigFromEnvDefaults(t *testing.T) {
	clearPoolEnv(t)

	cfg, err := PoolConfigFromEnv()
	if err != nil {
		t.Fatalf("PoolConfigFromEnv: %v", err)
	}
	if cfg.MaxOpenConns != 25 || cfg.MaxIdleConns != 10 {
		t.Fatalf("connection counts = (%d, %d), want (25, 10)", cfg.MaxOpenConns, cfg.MaxIdleConns)
	}
	if cfg.ConnMaxLifetime != 30*time.Minute {
		t.Fatalf("ConnMaxLifetime = %v, want 30m", cfg.ConnMaxLifetime)
	}
	if cfg.ConnMaxIdleTime != 5*time.Minute {
		t.Fatalf("ConnMaxIdleTime = %v, want 5m", cfg.ConnMaxIdleTime)
	}
	if got := DefaultPoolConfig(); got != cfg {
		t.Fatalf("DefaultPoolConfig = %+v, want %+v", got, cfg)
	}
}

func TestPoolConfigFromEnvOverrides(t *testing.T) {
	clearPoolEnv(t)
	t.Setenv(EnvMaxOpenConns, "40")
	t.Setenv(EnvMaxIdleConns, "16")
	t.Setenv(EnvConnMaxLifetimeSeconds, "900")
	t.Setenv(EnvConnMaxIdleTimeSeconds, "120")

	cfg, err := PoolConfigFromEnv()
	if err != nil {
		t.Fatalf("PoolConfigFromEnv: %v", err)
	}
	if cfg.MaxOpenConns != 40 || cfg.MaxIdleConns != 16 {
		t.Fatalf("connection counts = (%d, %d), want (40, 16)", cfg.MaxOpenConns, cfg.MaxIdleConns)
	}
	if cfg.ConnMaxLifetime != 15*time.Minute {
		t.Fatalf("ConnMaxLifetime = %v, want 15m", cfg.ConnMaxLifetime)
	}
	if cfg.ConnMaxIdleTime != 2*time.Minute {
		t.Fatalf("ConnMaxIdleTime = %v, want 2m", cfg.ConnMaxIdleTime)
	}
}

func TestPoolConfigFromEnvRejectsMalformedValues(t *testing.T) {
	cases := []struct {
		name string
		key  string
		val  string
	}{
		{name: "max open not int", key: EnvMaxOpenConns, val: "many"},
		{name: "max open zero", key: EnvMaxOpenConns, val: "0"},
		{name: "max idle negative", key: EnvMaxIdleConns, val: "-1"},
		{name: "lifetime not int", key: EnvConnMaxLifetimeSeconds, val: "soon"},
		{name: "lifetime zero", key: EnvConnMaxLifetimeSeconds, val: "0"},
		{name: "idle time malformed", key: EnvConnMaxIdleTimeSeconds, val: "5m"},
		{name: "idle time negative", key: EnvConnMaxIdleTimeSeconds, val: "-5"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearPoolEnv(t)
			t.Setenv(tc.key, tc.val)

			_, err := PoolConfigFromEnv()
			if err == nil {
				t.Fatalf("expected error for %s=%q", tc.key, tc.val)
			}
			if !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("error %q must name key %s", err, tc.key)
			}
		})
	}
}

func TestPoolConfigFromEnvRejectsIdleAboveOpen(t *testing.T) {
	clearPoolEnv(t)
	t.Setenv(EnvMaxOpenConns, "4")
	t.Setenv(EnvMaxIdleConns, "8")

	_, err := PoolConfigFromEnv()
	if err == nil {
		t.Fatal("expected error when idle conns exceed open conns")
	}
	for _, key := range []string{EnvMaxIdleConns, EnvMaxOpenConns} {
		if !strings.Contains(err.Error(), key) {
			t.Fatalf("error %q must mention %s", err, key)
		}
	}
}

type poolRecorder struct {
	maxOpen      int
	maxIdle      int
	lifetime     time.Duration
	idleTime     time.Duration
	openCalls    int
	idleCalls    int
	lifetimeCall int
	idleTimeCall int
}

func (p *poolRecorder) SetMaxOpenConns(n int) { p.maxOpen, p.openCalls = n, p.openCalls+1 }
func (p *poolRecorder) SetMaxIdleConns(n int) { p.maxIdle, p.idleCalls = n, p.idleCalls+1 }
func (p *poolRecorder) SetConnMaxLifetime(d time.Duration) {
	p.lifetime, p.lifetimeCall = d, p.lifetimeCall+1
}
func (p *poolRecorder) SetConnMaxIdleTime(d time.Duration) {
	p.idleTime, p.idleTimeCall = d, p.idleTimeCall+1
}

func TestApplyPoolConfigSetsAllFourParameters(t *testing.T) {
	rec := &poolRecorder{}
	cfg := PoolConfig{
		MaxOpenConns:    33,
		MaxIdleConns:    11,
		ConnMaxLifetime: 7 * time.Minute,
		ConnMaxIdleTime: 90 * time.Second,
	}

	applyPoolConfig(rec, cfg)

	if rec.maxOpen != 33 || rec.maxIdle != 11 || rec.lifetime != 7*time.Minute || rec.idleTime != 90*time.Second {
		t.Fatalf("recorded config = %+v", rec)
	}
	if rec.openCalls != 1 || rec.idleCalls != 1 || rec.lifetimeCall != 1 || rec.idleTimeCall != 1 {
		t.Fatalf("setter calls = open:%d idle:%d lifetime:%d idleTime:%d, want 1 each",
			rec.openCalls, rec.idleCalls, rec.lifetimeCall, rec.idleTimeCall)
	}
}

// --- openWithDialector 对真实 *sql.DB 应用连接池参数 ---

type stubDriver struct{}

func (stubDriver) Open(string) (driver.Conn, error) { return stubConn{}, nil }

type stubConnector struct{}

func (stubConnector) Connect(context.Context) (driver.Conn, error) { return stubConn{}, nil }
func (stubConnector) Driver() driver.Driver                        { return stubDriver{} }

type stubConn struct{}

func (stubConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("stub: prepare unsupported")
}
func (stubConn) Close() error              { return nil }
func (stubConn) Begin() (driver.Tx, error) { return nil, errors.New("stub: begin unsupported") }

type poolDialector struct {
	gorm.Dialector
	pool *sql.DB
}

func (poolDialector) Name() string { return "pool-test" }
func (d poolDialector) Initialize(db *gorm.DB) error {
	db.ConnPool = d.pool
	return nil
}
func (poolDialector) Migrator(*gorm.DB) gorm.Migrator { return nil }
func (poolDialector) DataTypeOf(*schema.Field) string { return "text" }
func (poolDialector) DefaultValueOf(*schema.Field) clause.Expression {
	return clause.Expr{SQL: "NULL"}
}
func (poolDialector) BindVarTo(w clause.Writer, _ *gorm.Statement, _ interface{}) { w.WriteByte('?') }
func (poolDialector) QuoteTo(w clause.Writer, str string)                         { w.WriteString(str) }
func (poolDialector) Explain(sql string, _ ...interface{}) string                 { return sql }
func (poolDialector) Translate(err error) error                                   { return err }

func TestOpenWithDialectorAppliesPoolConfig(t *testing.T) {
	pool := sql.OpenDB(stubConnector{})
	defer pool.Close()

	cfg := PoolConfig{
		MaxOpenConns:    17,
		MaxIdleConns:    6,
		ConnMaxLifetime: 3 * time.Minute,
		ConnMaxIdleTime: 45 * time.Second,
	}
	gdb, err := openWithDialector(poolDialector{pool: pool}, cfg)
	if err != nil {
		t.Fatalf("openWithDialector: %v", err)
	}
	if gdb == nil {
		t.Fatal("expected non-nil *gorm.DB")
	}
	if got := pool.Stats().MaxOpenConnections; got != cfg.MaxOpenConns {
		t.Fatalf("sql.DB MaxOpenConnections = %d, want %d", got, cfg.MaxOpenConns)
	}
}

func TestOpenRejectsInvalidPoolEnvBeforeDialing(t *testing.T) {
	clearPoolEnv(t)
	t.Setenv(EnvMaxOpenConns, "not-a-number")

	_, err := Open("postgres", "postgres://user:pass@127.0.0.1:1/iam?sslmode=disable")
	if err == nil {
		t.Fatal("expected error for malformed pool env")
	}
	if !strings.Contains(err.Error(), EnvMaxOpenConns) {
		t.Fatalf("error %q must name %s", err, EnvMaxOpenConns)
	}
}

func TestOpenRejectsUnsupportedDriver(t *testing.T) {
	clearPoolEnv(t)

	_, err := Open("sqlite", "file::memory:")
	if err == nil || !strings.Contains(err.Error(), "unsupported driver") {
		t.Fatalf("expected unsupported driver error, got %v", err)
	}
}
