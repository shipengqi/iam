// Package migrate owns migration ordering, idempotency, dialect translation and
// failure-recovery semantics. SQL files under migrations/<dialect> are artifacts
// rendered by this module; no shell script re-implements the loop.
package migrate

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Dialect identifies a supported SQL dialect adapter.
type Dialect string

const (
	Postgres Dialect = "postgres"
	MySQL    Dialect = "mysql"
)

// ParseDialect normalizes the names used by migrate.sh and the verify scripts.
func ParseDialect(s string) (Dialect, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "postgres", "postgresql":
		return Postgres, nil
	case "mysql":
		return MySQL, nil
	default:
		return "", fmt.Errorf("unsupported DB_DRIVER: %s", s)
	}
}

// Version is the numeric prefix of a migration file. Ordering is numeric, not
// lexical (the fixed six-digit prefix makes the two coincide today).
type Version int

// ParseVersion extracts a version from "000023_f2_delivery_receipts".
func ParseVersion(name string) (Version, error) {
	prefix, _, found := strings.Cut(name, "_")
	if !found || len(prefix) != 6 {
		return 0, fmt.Errorf("invalid migration name %q", name)
	}
	n, err := strconv.Atoi(prefix)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid migration version in %q", name)
	}
	return Version(n), nil
}

// String renders the stable six-digit version key stored in schema_migrations.
func (v Version) String() string { return fmt.Sprintf("%06d", int(v)) }

// BackfillKind names a side effect that may have been partially applied before
// a migration failed. Only declared backfills get a recovery policy.
type BackfillKind string

const (
	// AuditChainHead is the per-tenant head row initialized from audit_logs.
	AuditChainHead BackfillKind = "audit-chain-head"
)

// ConflictPolicy is the semantic contract for re-applying a declared backfill
// after partial application. Dialect adapters derive SQL from this value.
type ConflictPolicy string

const (
	// PreserveExisting keeps an already-recorded backfill result. Re-running a
	// partially applied migration never advances a chain head that a later
	// transaction may already have moved (ADR-0011: head + event in one tx).
	PreserveExisting ConflictPolicy = "preserve-existing"
	// AdvanceOverwrite is the legacy MySQL behavior. It is declared so the
	// contract can explicitly reject it; no adapter may render it.
	AdvanceOverwrite ConflictPolicy = "advance-overwrite"
)

// Recovery declares how a backfill behaves when its target row already exists.
type Recovery struct {
	Backfill BackfillKind
	Conflict ConflictPolicy
}

// Migration is one declaration in the ordered plan.
type Migration struct {
	Version Version
	Name    string
	// Dialects restricts a migration to one adapter; nil means both.
	Dialects []Dialect
	Recovery Recovery
}

// NumberingAlias records a non-destructive dialect numbering divergence.
// Migrations are never renumbered: the shadow version stays in its own
// dialect's sequence and is mapped to the equivalent semantic version.
type NumberingAlias struct {
	Dialect           Dialect
	Version           Version
	Name              string
	EquivalentVersion Version
	EquivalentDialect Dialect
	Note              string
}

// Declaration is the single source of truth for ordering and recovery.
type Declaration struct {
	Migrations []Migration
	Numbering  []NumberingAlias
}

// Declared returns the full declaration. Version 000013 exists only on MySQL:
// it splits out the active-key uniqueness that PostgreSQL keeps inline in
// 000012. Both dialects are planned in their native, non-renumbered sequence.
func Declared() Declaration {
	return Declaration{
		Migrations: []Migration{
			{Version: 1, Name: "000001_init"},
			{Version: 2, Name: "000002_audit_event_id"},
			{Version: 3, Name: "000003_webauthn_credentials"},
			{Version: 4, Name: "000004_federation_scim"},
			{Version: 5, Name: "000005_scim_standard"},
			{Version: 6, Name: "000006_role_permissions"},
			{Version: 7, Name: "000007_scim_gaps"},
			{Version: 8, Name: "000008_abac_policies"},
			{Version: 9, Name: "000009_tenant_region"},
			{Version: 10, Name: "000010_user_version"},
			{Version: 11, Name: "000011_drop_scim_user_ext_version"},
			{Version: 12, Name: "000012_jwks_keys"},
			{
				Version:  13,
				Name:     "000013_jwks_active_unique",
				Dialects: []Dialect{MySQL},
			},
			{Version: 14, Name: "000014_unique_exclude_soft_deleted"},
			{Version: 15, Name: "000015_unique_exclude_empty_keys"},
			{Version: 16, Name: "000016_identity_lifecycles"},
			{Version: 17, Name: "000017_authorization_scopes"},
			{Version: 18, Name: "000018_transactional_policy"},
			{Version: 19, Name: "000019_oidc_client_policy"},
			{Version: 20, Name: "000020_federated_identity_binding"},
			{Version: 21, Name: "000021_backchannel_logout"},
			{Version: 22, Name: "000022_reliable_event_delivery"},
			{
				Version: 23,
				Name:    "000023_f2_delivery_receipts",
				Recovery: Recovery{
					Backfill: AuditChainHead,
					Conflict: PreserveExisting,
				},
			},
			{Version: 24, Name: "000024_branding_draft"},
			{Version: 25, Name: "000025_org_mfa_policy"},
			{Version: 26, Name: "000026_tenant_jwks"},
			{Version: 27, Name: "000027_oauth_grants"},
			{Version: 28, Name: "000028_group_role_bindings"},
			{Version: 29, Name: "000029_service_accounts"},
			{Version: 30, Name: "000030_password_history"},
			{Version: 31, Name: "000031_terms_versions"},
			{Version: 32, Name: "000032_deletion_requests"},
			{Version: 33, Name: "000033_tenant_domain_unique"},
			{Version: 34, Name: "000034_rbac_deny_and_sod"},
			{Version: 35, Name: "000035_app_builtin"},
			{Version: 36, Name: "000036_app_permission_points"},
			{Version: 37, Name: "000037_app_verified_domains"},
			{Version: 38, Name: "000038_captcha_axes"},
			{Version: 39, Name: "000039_app_brandings"},
			{Version: 40, Name: "000040_totp_pending_enrollment"},
			{Version: 41, Name: "000041_identities_active_unique"},
			{Version: 42, Name: "000042_operational_retention_indexes"},
		},
		Numbering: []NumberingAlias{
			{
				Dialect:           MySQL,
				Version:           13,
				Name:              "000013_jwks_active_unique",
				EquivalentVersion: 12,
				EquivalentDialect: Postgres,
				Note: "MySQL 8 has no partial indexes, so the active-key unique " +
					"constraint that PostgreSQL inlines in 000012 is a later, " +
					"MySQL-only version. Keep both version keys stable; never " +
					"renumber or delete a recorded migration.",
			},
		},
	}
}

// ForDialect returns this dialect's migrations in ascending version order.
func (d Declaration) ForDialect(dialect Dialect) []Migration {
	out := make([]Migration, 0, len(d.Migrations))
	for _, m := range d.Migrations {
		if len(m.Dialects) == 0 {
			out = append(out, m)
			continue
		}
		for _, candidate := range m.Dialects {
			if candidate == dialect {
				out = append(out, m)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out
}

// Backfill returns the declared recovery policy for a migration, if any.
func (m Migration) Backfill() (Recovery, bool) {
	return m.Recovery, m.Recovery.Backfill != ""
}
