package repository

import "errors"

var (
	ErrNotFound      = errors.New("repository: not found")
	ErrDuplicateCode = errors.New("repository: duplicate code")
	ErrOrgDepthLimit = errors.New("repository: org depth limit exceeded")
)
