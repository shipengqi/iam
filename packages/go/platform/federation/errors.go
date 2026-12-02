package federation

import (
	"errors"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

// APIError is the single status vocabulary for Federated Identity Binding
// failures. Both the authentication and administration apps cross this seam so
// the same domain fact cannot mean 400 in one handler and 503 in another.
//
// It returns nil for failures outside this vocabulary: the caller then decides
// its own fail-closed fallback, keeping the app-specific message local.
func APIError(err error) *response.APIError {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrMappingDenied):
		return response.NewAPIError(response.CodeForbidden, "identity mapping actor is missing", nil)
	case errors.Is(err, ErrAccountNotActive):
		return response.NewAPIError(response.CodeNotFound, "account is not active", nil)
	case errors.Is(err, ErrSubjectInvalid), errors.Is(err, ErrSourceInvalid):
		return response.NewAPIError(response.CodeValidation, "invalid identity binding source or subject", nil)
	case errors.Is(err, ErrLinkConflict), errors.Is(err, ErrEmailInUse):
		return response.NewAPIError(response.CodeConflict, "identity is bound to another account", nil)
	}
	// Structured API errors (including wrapped ones) keep their status: a
	// 403 cross-region denial or a 503 store outage must not become a 401.
	var apiErr *response.APIError
	if errors.As(err, &apiErr) {
		return apiErr
	}
	return nil
}
