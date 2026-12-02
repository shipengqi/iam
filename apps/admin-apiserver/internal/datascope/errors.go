package datascope

import "errors"

var (
	ErrInvalidInput   = errors.New("datascope: invalid input")
	ErrSubjectMissing = errors.New("datascope: authenticated subject is missing")
)
