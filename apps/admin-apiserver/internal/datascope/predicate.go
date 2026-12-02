package datascope

import (
	"errors"
	"regexp"

	"gorm.io/gorm"
)

// ErrNoRows is the "definitely no rows" result of ScopePredicate. It is not a
// database failure: callers choose their own empty-result semantics (404 for
// single-row reads, an empty slice for collections).
var ErrNoRows = errors.New("datascope: scope cannot match any row")

var predicateIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)

// ScopePredicate composes q with the authoritative organization-scope rule.
//
// orgColumn is the qualified organization-id column of the relation being
// filtered ("m.org_id", "user_orgs.org_id", "role_bindings.org_id").
// membershipRelation, when non-empty, is the alias of a user_orgs relation
// already joined into q; its ended_at IS NULL condition is added here and
// nowhere else. Joins and correlated subqueries stay at the call site.
//
// An empty scope returns ErrNoRows instead of an unrestricted query. A
// tenant-wide scope adds no organization restriction.
func ScopePredicate(q *gorm.DB, scope Scope, orgColumn, membershipRelation string) (*gorm.DB, error) {
	if q == nil || !predicateIdentifier.MatchString(orgColumn) ||
		(membershipRelation != "" && !predicateIdentifier.MatchString(membershipRelation)) {
		return nil, ErrInvalidPredicate
	}
	if scope.Empty() {
		return nil, ErrNoRows
	}
	if membershipRelation != "" {
		q = q.Where(membershipRelation + ".ended_at IS NULL")
	}
	if scope.TenantWide {
		return q, nil
	}
	return q.Where(orgColumn+" IN ?", scope.OrgIDs()), nil
}
