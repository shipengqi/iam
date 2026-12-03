package credentialgate_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
)

type checkerFunc func(context.Context, string, string, int64) error

func (f checkerFunc) Check(ctx context.Context, tid, uid string, version int64) error {
	return f(ctx, tid, uid, version)
}

type clientFunc func(string, string, string) error

func (f clientFunc) Check(grant, scope, resource string) error { return f(grant, scope, resource) }

type readerFunc func(context.Context, string, string) (credentialgate.Client, error)

func (f readerFunc) GetByClientID(ctx context.Context, tid, cid string) (credentialgate.Client, error) {
	return f(ctx, tid, cid)
}

type revocationsFunc func(context.Context, credentialgate.Claims) (bool, error)

func (f revocationsFunc) IsRevoked(ctx context.Context, claims credentialgate.Claims) (bool, error) {
	return f(ctx, claims)
}

func TestGuardDecidesAllOperationsThroughOneInvariant(t *testing.T) {
	tests := []struct {
		name        string
		checker     credentialgate.Checker
		clients     credentialgate.ClientReader
		revocations credentialgate.Revocations
		want        error
	}{
		{
			name:    "generation mismatch is denied",
			checker: checkerFunc(func(context.Context, string, string, int64) error { return credentialstate.ErrInvalid }),
			clients: readerFunc(func(context.Context, string, string) (credentialgate.Client, error) {
				return clientFunc(func(string, string, string) error { return nil }), nil
			}),
			revocations: revocationsFunc(func(context.Context, credentialgate.Claims) (bool, error) { return false, nil }),
			want:        credentialgate.ErrDenied,
		},
		{
			name:    "authoritative state unavailable is 503",
			checker: checkerFunc(func(context.Context, string, string, int64) error { return errors.New("db down") }),
			clients: readerFunc(func(context.Context, string, string) (credentialgate.Client, error) {
				return clientFunc(func(string, string, string) error { return nil }), nil
			}),
			revocations: revocationsFunc(func(context.Context, credentialgate.Claims) (bool, error) { return false, nil }),
			want:        credentialgate.ErrStateUnavailable,
		},
		{
			name:    "revoked context is denied",
			checker: checkerFunc(func(context.Context, string, string, int64) error { return nil }),
			clients: readerFunc(func(context.Context, string, string) (credentialgate.Client, error) {
				return clientFunc(func(string, string, string) error { return nil }), nil
			}),
			revocations: revocationsFunc(func(context.Context, credentialgate.Claims) (bool, error) { return true, nil }),
			want:        credentialgate.ErrDenied,
		},
		{
			name:    "revocation state unavailable is 503",
			checker: checkerFunc(func(context.Context, string, string, int64) error { return nil }),
			clients: readerFunc(func(context.Context, string, string) (credentialgate.Client, error) {
				return clientFunc(func(string, string, string) error { return nil }), nil
			}),
			revocations: revocationsFunc(func(context.Context, credentialgate.Claims) (bool, error) { return false, errors.New("redis down") }),
			want:        credentialgate.ErrStateUnavailable,
		},
		{
			name:    "client policy denial is denied",
			checker: checkerFunc(func(context.Context, string, string, int64) error { return nil }),
			clients: readerFunc(func(context.Context, string, string) (credentialgate.Client, error) {
				return clientFunc(func(string, string, string) error { return errors.New("inactive") }), nil
			}),
			revocations: revocationsFunc(func(context.Context, credentialgate.Claims) (bool, error) { return false, nil }),
			want:        credentialgate.ErrDenied,
		},
		{
			name:    "valid state passes",
			checker: checkerFunc(func(context.Context, string, string, int64) error { return nil }),
			clients: readerFunc(func(context.Context, string, string) (credentialgate.Client, error) {
				return clientFunc(func(string, string, string) error { return nil }), nil
			}),
			revocations: revocationsFunc(func(context.Context, credentialgate.Claims) (bool, error) { return false, nil }),
			want:        nil,
		},
	}
	facts := credentialgate.Facts{TenantID: "t1", UserID: "u1", ClientID: "c1", CredentialVersion: 1}
	for _, tt := range tests {
		for _, op := range []credentialgate.Operation{
			credentialgate.OperationIssue, credentialgate.OperationVerify,
			credentialgate.OperationRefresh, credentialgate.OperationRevalidate,
		} {
			t.Run(tt.name+"/"+string(op), func(t *testing.T) {
				gate := credentialgate.New(tt.checker, tt.clients, tt.revocations, "iam-admin")
				if err := gate.Check(context.Background(), op, facts); !errors.Is(err, tt.want) {
					t.Fatalf("Check = %v, want %v", err, tt.want)
				}
			})
		}
	}
}

func TestNewRejectsMissingDependencies(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("production gate must reject nil dependencies")
		}
	}()
	credentialgate.New(nil, nil, nil, "")
}
