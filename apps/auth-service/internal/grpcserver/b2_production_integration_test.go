package grpcserver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// Signed fixture credentials exercise formal auth/admin binaries. They do not
// stand in for the C2 platform MFA enrollment/login acceptance.
func TestB2ProductionAuthorization(t *testing.T) {
	target := os.Getenv("B2_AUTH_GRPC_TARGET")
	adminURL := os.Getenv("B2_ADMIN_URL")
	if target == "" || adminURL == "" {
		t.Skip("formal B2 auth/admin processes are required")
	}
	t.Setenv("B1_DB_DRIVER", "postgres")
	t.Setenv("B1_DB_DSN", os.Getenv("DB_DSN"))
	gdb, _, tid, uid := dbtest.New(t)
	store := db.New(gdb)
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := authpb.NewAuthServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	health, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil || health.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatal("formal grpc is not serving")
	}
	pid := os.Getenv("B2_PLATFORM_TENANT")
	puid := os.Getenv("B2_PLATFORM_USER")
	var root domain.User
	if err := gdb.Select("id, tenant_id, credential_version").First(&root, "tenant_id = ? AND id = ?", pid, puid).Error; err != nil {
		t.Fatal("controlled platform bootstrap is required")
	}
	keys := oidc.NewKeyManager(os.Getenv("AUTH_ISSUER"), oidc.NewTestGate(credentialstate.New(store), nil, nil, ""))
	if _, err := oidc.EnsureActiveKey(ctx, keys, oidc.NewGormKeyStore(store)); err != nil {
		t.Fatal("production key ring unavailable")
	}
	sign := func(tid, uid string, cv int64) string {
		t.Helper()
		token, err := keys.Sign(oidc.TokenClaims{TenantID: tid, Subject: uid, CredentialVersion: cv, Audience: "console", Roles: []string{"superadmin"}}, time.Minute)
		if err != nil {
			t.Fatal("sign fixture credential failed")
		}
		return token
	}
	rootToken := sign(pid, puid, root.CredentialVersion)
	businessToken := sign(tid, uid, 1)
	authorize := func(token, target, resource string) *authpb.AuthorizeResponse {
		t.Helper()
		r, err := client.Authorize(ctx, &authpb.AuthorizeRequest{Token: token, TenantId: target, Resource: resource, Action: "get"})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	request := func(token, tenant, method, path, body string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, adminURL+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Tenant-ID", tenant)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal("formal admin request failed")
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		parsed := map[string]any{}
		_ = json.Unmarshal(data, &parsed)
		return resp.StatusCode, parsed
	}
	r := authorize(businessToken, tid, "/api/v1/tenants")
	if r.GetAllowed() || r.GetPlatformAuthority() {
		t.Fatal("business role claim bypassed formal grpc")
	}
	code, _ := request(businessToken, tid, "GET", "/api/v1/tenants", "")
	if code != 403 {
		t.Fatalf("business platform gate: %d", code)
	}
	r = authorize(rootToken, tid, "/api/v1/users")
	if !r.GetAllowed() || r.GetUserId() != puid || r.GetIdentityTenantId() != pid || r.GetTenantId() != tid || !r.GetPlatformAuthority() {
		t.Fatal("formal actor/target projection invalid")
	}
	code, _ = request(rootToken, tid, "GET", "/api/v1/users", "")
	if code != 200 {
		t.Fatalf("platform target users: %d", code)
	}
	code, _ = request(rootToken, pid, "GET", "/api/v1/tenants/"+tid, "")
	if code != 200 {
		t.Fatalf("platform path target resolution: %d", code)
	}
	code, _ = request(rootToken, tid, "POST", "/api/v1/roles", "{\"code\":\"superadmin\",\"name\":\"Fake platform\",\"scope_type\":\"tenant\"}")
	if code != 400 {
		t.Fatalf("reserved business role create: %d", code)
	}
	code, _ = request(rootToken, pid, "PATCH", "/api/v1/tenants/"+tid, "{\"status\":\"suspended\"}")
	if code != 200 {
		t.Fatalf("suspend target: %d", code)
	}
	r = authorize(rootToken, tid, "/api/v1/users")
	if !r.GetAllowed() {
		t.Fatal("disabled business target blocked governance")
	}
	r = authorize(businessToken, tid, "/api/v1/users")
	if r.GetAllowed() || r.GetErrorCode() != "TENANT_DISABLED" {
		t.Fatal("disabled identity domain allowed")
	}
	code, _ = request(rootToken, pid, "PATCH", "/api/v1/tenants/"+tid, "{\"status\":\"active\"}")
	if code != 200 {
		t.Fatalf("recover target: %d", code)
	}
	platform := platformauth.New(store)
	manager := domain.WithUser(domain.WithTenant(context.Background(), pid), puid)
	secondary := domain.User{ID: "s_" + uid, TenantID: pid, Username: "s_" + uid, PasswordHash: "$2a$12$DssJ/rz2sINc41T1c2P7UOfDr4UdHUYkT.V/LBJRZd1ONxXS6Njcu"}
	t.Cleanup(func() {
		for _, table := range []string{"platform_grants", "platform_accounts", "users"} {
			if err := gdb.Exec("DELETE FROM "+table+" WHERE tenant_id = ? AND "+map[string]string{"platform_grants": "user_id", "platform_accounts": "user_id", "users": "id"}[table]+" = ?", pid, secondary.ID).Error; err != nil {
				t.Error(err)
			}
		}
	})
	if err := platform.CreateAccount(manager, secondary); err != nil {
		t.Fatal(err)
	}
	if err := platform.Grant(manager, domain.PlatformGrant{TenantID: pid, UserID: secondary.ID, Capability: "tenant.manage", TargetTenantID: &tid}); err != nil {
		t.Fatal(err)
	}
	secondaryToken := sign(pid, secondary.ID, 1)
	code, _ = request(secondaryToken, tid, "GET", "/api/v1/users", "")
	if code != 200 {
		t.Fatalf("limited platform target: %d", code)
	}
	code, _ = request(secondaryToken, pid, "GET", "/api/v1/tenants", "")
	if code != 403 {
		t.Fatal("limited grant leaked global tenant directory")
	}
	var grant domain.PlatformGrant
	if err := gdb.First(&grant, "tenant_id = ? AND user_id = ?", pid, secondary.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := platform.Revoke(manager, grant.ID); err != nil {
		t.Fatal(err)
	}
	r = authorize(secondaryToken, tid, "/api/v1/users")
	if r.GetAllowed() || r.GetPlatformAuthority() {
		t.Fatal("revoked grant allowed formal grpc")
	}
	code, _ = request(secondaryToken, tid, "GET", "/api/v1/users", "")
	if code != 403 {
		t.Fatalf("revoked platform HTTP authorization: %d", code)
	}
	t.Log("formal auth/admin: business denial, independent platform targeting, target recovery, reserved-role rejection and immediate platform revoke passed")
}
