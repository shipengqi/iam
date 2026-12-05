package credentialgate_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
)

func TestServiceActorSkipsUserGenerationButKeepsClientAndRevocationChecks(t *testing.T) {
	ctx := context.Background()
	checkerCalled := false
	gate := credentialgate.New(
		checkerFunc(func(context.Context, string, string, int64) error {
			checkerCalled = true
			return credentialstate.ErrAccountNotFound
		}),
		readerFunc(func(_ context.Context, tid, cid string) (credentialgate.Client, error) {
			if tid != "t1" || cid != "sa" {
				t.Fatalf("unexpected client lookup: %s/%s", tid, cid)
			}
			return clientFunc(func(grant, _, _ string) error {
				if grant != "client_credentials" {
					t.Errorf("grant = %q", grant)
				}
				return nil
			}), nil
		}),
		revocationsFunc(func(context.Context, credentialgate.Claims) (bool, error) { return false, nil }),
		"iam-userinfo",
	)
	facts := credentialgate.Facts{
		TenantID: "t1", UserID: "svc_1", ClientID: "sa", Scope: "billing.read",
		Audience: "iam-userinfo", Grant: "client_credentials", ActorType: credentialgate.ActorService,
	}
	if err := gate.Check(ctx, credentialgate.OperationIssue, facts); err != nil {
		t.Fatalf("service actor denied: %v", err)
	}
	if checkerCalled {
		t.Fatal("service actor must not consult user generation")
	}

	// client 策略仍必须命中：未登记 grant 的机器同样被拒。
	deny := credentialgate.New(
		checkerFunc(func(context.Context, string, string, int64) error { return nil }),
		readerFunc(func(context.Context, string, string) (credentialgate.Client, error) {
			return clientFunc(func(string, string, string) error {
				return errors.New("grant not registered")
			}), nil
		}),
		revocationsFunc(func(context.Context, credentialgate.Claims) (bool, error) { return false, nil }),
		"iam-userinfo",
	)
	if err := deny.Check(ctx, credentialgate.OperationIssue, facts); !errors.Is(err, credentialgate.ErrDenied) {
		t.Fatalf("unregistered service grant err = %v, want denied", err)
	}
}
