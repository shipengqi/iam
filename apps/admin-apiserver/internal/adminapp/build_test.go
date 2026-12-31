package adminapp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/db"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

type noopAuthClient struct{}

func (noopAuthClient) Authorize(context.Context, *authpb.AuthorizeRequest, ...grpc.CallOption) (*authpb.AuthorizeResponse, error) {
	return &authpb.AuthorizeResponse{}, nil
}
func (noopAuthClient) SendEmailVerification(context.Context, *authpb.SendEmailVerificationRequest, ...grpc.CallOption) (*authpb.SendEmailVerificationResponse, error) {
	return &authpb.SendEmailVerificationResponse{}, nil
}
func (noopAuthClient) GetUserLockouts(context.Context, *authpb.GetUserLockoutsRequest, ...grpc.CallOption) (*authpb.GetUserLockoutsResponse, error) {
	return &authpb.GetUserLockoutsResponse{}, nil
}
func (noopAuthClient) RevokeUserTokens(context.Context, *authpb.RevokeUserTokensRequest, ...grpc.CallOption) (*authpb.RevokeUserTokensResponse, error) {
	return &authpb.RevokeUserTokensResponse{}, nil
}
func (noopAuthClient) ValidateToken(context.Context, *authpb.ValidateTokenRequest, ...grpc.CallOption) (*authpb.ValidateTokenResponse, error) {
	return &authpb.ValidateTokenResponse{}, nil
}
func (noopAuthClient) ClearLockout(context.Context, *authpb.ClearLockoutRequest, ...grpc.CallOption) (*authpb.ClearLockoutResponse, error) {
	return &authpb.ClearLockoutResponse{}, nil
}

func TestBuildRejectsMissingDependencies(t *testing.T) {
	if _, err := Build(Infra{}); err == nil {
		t.Fatal("Build accepted a missing store")
	}
	if _, err := Build(Infra{Store: &db.Store{}}); err == nil {
		t.Fatal("Build accepted a missing auth client")
	}
}

func TestBuildServesAndShutsDownWithoutBroker(t *testing.T) {
	t.Setenv("MQ_DRIVER", "rabbitmq")
	t.Setenv("RABBITMQ_URL", "amqp://127.0.0.1:1")
	app, err := Build(Infra{Store: &db.Store{}, AuthClient: &noopAuthClient{}})
	if err != nil {
		t.Fatalf("build without broker: %v", err)
	}
	t.Cleanup(func() { _ = app.Shutdown(context.Background()) })
	if !app.Ready() {
		t.Fatal("app is not ready")
	}
	w := httptest.NewRecorder()
	app.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("readyz status = %d, want 200", w.Code)
	}
	if err := app.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	app.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if app.Ready() || w.Code != http.StatusServiceUnavailable {
		t.Fatalf("shutdown readiness = %v, status = %d", app.Ready(), w.Code)
	}
}
