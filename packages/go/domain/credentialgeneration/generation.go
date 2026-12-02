// Package credentialgeneration owns the rule for advancing a Credential
// Generation (凭据代际). A generation invalidates every authentication
// performed under the prior generation (ADR-0005).
//
// The rule is pure: an adapter applies the returned version inside the same
// transaction as the account change that caused it. Explicit global
// invalidation (for example global sign-out) is an unconditional bump and does
// not go through this rule.
package credentialgeneration

import "github.com/iam-platform/iam/packages/go/domain"

// Next returns the generation to persist alongside next, and whether the
// generation actually advanced.
//
// Only a change to authentication material, or an active-to-suspended
// transition, invalidates prior authentication. Profile edits and lifting a
// suspension must not (ADR-0005: name and avatar changes do not invalidate
// login; organization permission revocation is handled by ADR-0004).
func Next(old, next domain.User) (version int64, changed bool) {
	version = old.CredentialVersion
	if old.PasswordHash != next.PasswordHash ||
		old.Phone != next.Phone ||
		old.Email != next.Email ||
		(old.Status == domain.AccountActive && next.Status == domain.AccountSuspended) {
		version++
		changed = true
	}
	return version, changed
}
