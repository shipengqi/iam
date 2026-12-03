package migrate

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Check validates that the SQL artifacts match the declaration without any DSN.
// It is the implementation behind `migcontract check` and the parity test.
func Check(root string) error {
	decl := Declared()
	for _, dialect := range []Dialect{Postgres, MySQL} {
		dir := filepath.Join(root, string(dialect))
		entries, err := os.ReadDir(dir)
		if err != nil {
			return fmt.Errorf("list %s migrations: %w", dialect, err)
		}
		seen := map[Version]bool{}
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".up.sql") {
				continue
			}
			version, err := ParseVersion(strings.TrimSuffix(name, ".up.sql"))
			if err != nil {
				return err
			}
			seen[version] = true
		}
		steps, err := Plan(Config{Root: root, Dialect: dialect, Declaration: decl})
		if err != nil {
			return err
		}
		for _, step := range steps {
			version := step.Migration.Version
			if !seen[version] {
				return fmt.Errorf("%s: declared version %s has no artifact", dialect, version)
			}
			delete(seen, version)
			recovery, ok := step.Migration.Backfill()
			if !ok {
				continue
			}
			clause, err := ConflictSQL(dialect, recovery.Conflict)
			if err != nil {
				return err
			}
			if !strings.Contains(step.SQL, clause) {
				return fmt.Errorf("%s %s: missing declared conflict clause %q", dialect, version, clause)
			}
			if dialect == MySQL && strings.Contains(step.SQL, "VALUES(sequence)") {
				return fmt.Errorf("mysql %s: backfill advances an existing chain head", version)
			}
		}
		if len(seen) > 0 {
			return fmt.Errorf("%s: undeclared migration artifacts remain: %v", dialect, versionList(seen))
		}
	}
	// Numbering aliases must reference a real version on the other dialect.
	for _, alias := range decl.Numbering {
		if !hasVersion(decl.ForDialect(alias.Dialect), alias.Version) {
			return fmt.Errorf("numbering alias %s %s is not declared", alias.Dialect, alias.Version)
		}
		if !hasVersion(decl.ForDialect(alias.EquivalentDialect), alias.EquivalentVersion) {
			return fmt.Errorf("numbering alias %s %s has no equivalent %s %s",
				alias.Dialect, alias.Version, alias.EquivalentDialect, alias.EquivalentVersion)
		}
	}
	return nil
}

func hasVersion(migrations []Migration, version Version) bool {
	for _, m := range migrations {
		if m.Version == version {
			return true
		}
	}
	return false
}

func versionList(seen map[Version]bool) []string {
	out := make([]string, 0, len(seen))
	for version := range seen {
		out = append(out, version.String())
	}
	sort.Strings(out)
	return out
}
