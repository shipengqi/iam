package migrate

import (
	"fmt"
	"strings"
)

// GuardQuery is the idempotency guard shared by every adapter. Applied returns
// true only when the recorded count is one.
func GuardQuery(version Version) string {
	return fmt.Sprintf("SELECT COUNT(*) FROM schema_migrations WHERE version='%s';", version)
}

// RecordStatement commits a version after the migration body succeeds.
func RecordStatement(version Version) string {
	return fmt.Sprintf("INSERT INTO schema_migrations(version) VALUES ('%s');", version)
}

// EnsureTable creates the version ledger. Production migrate.sh asks the CLI to
// run this before the plan; verify scripts create their own disposable ledger.
func EnsureTable(dialect Dialect) (string, error) {
	switch dialect {
	case Postgres:
		return "CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now());", nil
	case MySQL:
		return "CREATE TABLE IF NOT EXISTS schema_migrations (version VARCHAR(64) PRIMARY KEY, applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP);", nil
	default:
		return "", fmt.Errorf("unsupported dialect %q", dialect)
	}
}

// RenderSQL wraps a migration body with the dialect's version-recording
// semantics. PostgreSQL records the version in the same transaction as the DDL;
// MySQL relies on conditional DDL and records the version only after the body
// succeeds, so a partially applied body can be re-run safely.
func RenderSQL(dialect Dialect, version Version, body string) (string, error) {
	record := RecordStatement(version)
	switch dialect {
	case Postgres:
		return "BEGIN;\n" + strings.TrimSpace(body) + "\n\n" + record + "\nCOMMIT;\n", nil
	case MySQL:
		return strings.TrimSpace(body) + "\n\n" + record + "\n", nil
	default:
		return "", fmt.Errorf("unsupported dialect %q", dialect)
	}
}

// ConflictSQL derives the conflict clause for a declared backfill. Both
// adapters are generated from the same semantic policy, so a partially applied
// re-run can never advance a chain head that a committed transaction owns.
func ConflictSQL(dialect Dialect, policy ConflictPolicy) (string, error) {
	if policy != PreserveExisting {
		return "", fmt.Errorf("backfill conflict policy %q would overwrite an existing chain head", policy)
	}
	switch dialect {
	case Postgres:
		return "ON CONFLICT (tenant_id) DO NOTHING", nil
	case MySQL:
		// A no-op duplicate-key update preserves the stored head instead of
		// replacing it with VALUES(sequence)/VALUES(head_hash).
		return "ON DUPLICATE KEY UPDATE tenant_id = tenant_id", nil
	default:
		return "", fmt.Errorf("unsupported dialect %q", dialect)
	}
}
