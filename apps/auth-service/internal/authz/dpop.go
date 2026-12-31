package authz

import (
	"context"
	"crypto/subtle"
	"errors"
	"github.com/iam-platform/iam/apps/auth-service/internal/dpop"
	"strings"
)

type DPoPVerifier interface {
	Verify(context.Context, string, string, string, string) (dpop.Proof, error)
}

var (
	ErrDPoPProofRequired   = errors.New("DPoP proof required")
	ErrDPoPProofInvalid    = errors.New("invalid DPoP proof")
	ErrDPoPUnexpectedProof = errors.New("token is not DPoP-bound")
)

// VerifyDPoPBinding is the single RFC 9449 cnf.jkt possession guard shared by
// userinfo, RFC 7662 introspect, and authorize-check:
//   - DPoP-bound token (cnfJKT != "") requires a valid proof matching cnfJKT;
//   - Bearer token (cnfJKT == "") rejects any attached DPoP proof.
func VerifyDPoPBinding(ctx context.Context, verifier DPoPVerifier, cnfJKT, proof, method, uri, token string) error {
	proof = strings.TrimSpace(proof)
	if cnfJKT == "" {
		if proof != "" {
			return ErrDPoPUnexpectedProof
		}
		return nil
	}
	if proof == "" || verifier == nil || strings.TrimSpace(method) == "" || strings.TrimSpace(uri) == "" {
		return ErrDPoPProofRequired
	}
	p, err := verifier.Verify(ctx, proof, method, uri, token)
	if err != nil || subtle.ConstantTimeCompare([]byte(cnfJKT), []byte(p.JKT)) != 1 {
		return ErrDPoPProofInvalid
	}
	return nil
}
