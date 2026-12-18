package datascope

import "errors"

var (
	ErrInvalidInput     = errors.New("datascope: invalid input")
	ErrSubjectMissing   = errors.New("datascope: authenticated subject is missing")
	ErrRouteNotDeclared = errors.New("datascope: management route is not declared")
	// ErrInvalidPredicate rejects a caller-supplied column/alias that is not a
	// plain SQL identifier; predicates are built with string concatenation.
	ErrInvalidPredicate = errors.New("datascope: invalid predicate identifier")
)
