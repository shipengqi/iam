package grpcserver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Two formal auth processes and the formal admin process. Fixture tokens use
// the production signing key/current generation; C2 MFA login is not claimed.
func TestB3ProductionTwoReplicasAndDurableWrites(t *testing.T) {
	targets := strings.Split(os.Getenv("B3_AUTH_GRPC_TARGETS"), ",")
	adminURL := os.Getenv("B3_ADMIN_URL")
	if len(targets) != 2 || adminURL == "" {
		t.Skip("two formal auth processes and formal admin are required")
	}
	t.Setenv("B1_DB_DRIVER", "postgres")
	t.Setenv("B1_DB_DSN", os.Getenv("DB_DSN"))
	gdb, _, tid, uid := dbtest.New(t)
	store := db.New(gdb)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var clients []authpb.AuthServiceClient
	for _, target := range targets {
		conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		clients = append(clients, authpb.NewAuthServiceClient(conn))
	}
	pid, puid := "p-platform", "p-platform-admin"
	var root domain.User
	if err := gdb.Select("id,tenant_id,credential_version").First(&root, "tenant_id = ? AND id = ?", pid, puid).Error; err != nil {
		t.Fatal("controlled platform bootstrap required")
	}
	keys := oidc.NewKeyManager(os.Getenv("AUTH_ISSUER"), oidc.NewTestGate(credentialstate.New(store), nil, nil, ""))
	if _, err := oidc.EnsureActiveKey(ctx, keys, oidc.NewGormKeyStore(store)); err != nil {
		t.Fatal("formal signing keys unavailable")
	}
	clientID := "b3-" + tid
	for _, identity := range []string{tid, pid} {
		app := domain.App{ID: tid + "-app-" + identity[:2], TenantID: identity, ClientID: clientID, Name: "B3 fixture", Status: "active", Scopes: "[\"openid\"]", ResourceAudiences: "[\"iam-admin\"]", RedirectURIs: "[]", GrantTypes: "[\"authorization_code\"]", AllowedOrigins: "[]"}
		if err := gdb.Create(&app).Error; err != nil {
			t.Fatal(err)
		}
		identity := identity
		t.Cleanup(func() {
			if err := gdb.Exec("DELETE FROM apps WHERE tenant_id=? AND client_id=?", identity, clientID).Error; err != nil {
				t.Error(err)
			}
		})
	}
	sign := func(tid, uid string, cv int64) string {
		t.Helper()
		token, err := keys.Sign(oidc.TokenClaims{TenantID: tid, Subject: uid, CredentialVersion: cv, Audience: oidc.AdminAudience, ClientID: clientID, Scope: "openid", Roles: []string{"superadmin"}}, 2*time.Minute)
		if err != nil {
			t.Fatal("fixture signing failed")
		}
		return token
	}
	rootToken, userToken := sign(pid, puid, root.CredentialVersion), sign(tid, uid, 1)
	request := func(method, path string, body any, key string) (int, map[string]any) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, method, adminURL+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+rootToken)
		req.Header.Set("X-Tenant-ID", tid)
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal("formal admin request failed")
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		parsed := map[string]any{}
		_ = json.Unmarshal(raw, &parsed)
		return resp.StatusCode, parsed
	}
	create := func(path string, body any) string {
		t.Helper()
		code, payload := request("POST", path, body, "")
		if code != 201 {
			t.Fatalf("create %s HTTP %d", path, code)
		}
		data, ok := payload["data"].(map[string]any)
		if !ok {
			t.Fatal("missing create result")
		}
		id, ok := data["id"].(string)
		if !ok || id == "" {
			t.Fatal("missing create ID")
		}
		return id
	}
	role := create("/api/v1/roles", map[string]any{"code": "reader", "name": "Reader", "scope_type": "tenant"})
	permission := create("/api/v1/permissions", map[string]any{"code": "read-users", "resource": "/api/v1/users", "action": "get"})
	if code, _ := request("POST", "/api/v1/roles/"+role+"/permissions", map[string]any{"permission_id": permission}, ""); code != 200 && code != 201 && code != 204 {
		t.Fatalf("grant permission HTTP %d", code)
	}
	binding := create("/api/v1/role-bindings", map[string]any{"user_id": uid, "role_id": role})
	check := func(want bool) {
		t.Helper()
		for i, client := range clients {
			response, err := client.Authorize(ctx, &authpb.AuthorizeRequest{Token: userToken, TenantId: tid, Resource: "/api/v1/users", Action: "get"})
			if err != nil || response.GetErrorCode() != "" || response.GetAllowed() != want {
				t.Fatalf("replica %d allowed=%v code=%s err=%v", i, response.GetAllowed(), response.GetErrorCode(), err)
			}
			var tenant domain.Tenant
			if err := gdb.First(&tenant, "id = ?", tid).Error; err != nil {
				t.Fatal(err)
			}
			if response.GetPolicyVersion() != tenant.PolicyVersion {
				t.Fatalf("replica %d tagged stale version", i)
			}
		}
	}
	check(true)
	if code, _ := request("DELETE", "/api/v1/roles/"+role+"/permissions/"+permission, nil, ""); code != 204 && code != 200 {
		t.Fatalf("revoke permission HTTP %d", code)
	}
	check(false)
	if code, _ := request("POST", "/api/v1/roles/"+role+"/permissions", map[string]any{"permission_id": permission}, ""); code != 200 && code != 201 && code != 204 {
		t.Fatalf("restore permission HTTP %d", code)
	}
	check(true)
	if code, _ := request("DELETE", "/api/v1/role-bindings/"+binding, nil, ""); code != 204 && code != 200 {
		t.Fatalf("revoke binding HTTP %d", code)
	}
	check(false)
	var events []uow.Outbox
	if err := gdb.Where("tenant_id = ?", tid).Find(&events).Error; err != nil || len(events) < 7 {
		t.Fatal("formal mutations did not persist durable events")
	}
	for _, row := range events {
		if row.PublishedAt != nil {
			t.Fatal("test requires relay stopped and all messages undelivered")
		}
		var envelope map[string]any
		if err := json.Unmarshal([]byte(row.EventJSON), &envelope); err != nil {
			t.Fatal(err)
		}
		payload := envelope["payload"].(map[string]any)
		if payload["actor_id"] != puid || payload["identity_tenant_id"] != pid {
			t.Fatal("durable event lost actual actor or identity domain")
		}
	}
	// A retry after a committed response recovers the same organization and does
	// not repeat its mutation, event or authority version.
	body := map[string]any{"code": "recovered", "name": "Recovered"}
	code, first := request("POST", "/api/v1/orgs", body, "create-once")
	if code != 201 {
		t.Fatalf("idempotent create HTTP %d", code)
	}
	var before domain.Tenant
	gdb.First(&before, "id = ?", tid)
	code, second := request("POST", "/api/v1/orgs", body, "create-once")
	if code != 201 {
		t.Fatalf("result recovery HTTP %d", code)
	}
	a, _ := json.Marshal(first["data"])
	b, _ := json.Marshal(second["data"])
	if !bytes.Equal(a, b) {
		t.Fatal("retry changed committed response")
	}
	var after domain.Tenant
	gdb.First(&after, "id = ?", tid)
	if after.PolicyVersion != before.PolicyVersion {
		t.Fatal("retry advanced authority")
	}
	var n int64
	gdb.Model(&uow.Operation{}).Where("tenant_id = ?", tid).Count(&n)
	if n != 1 {
		t.Fatal("formal retry receipt missing")
	}
	t.Log("two formal replicas reject permission and binding revocation while durable events remain unpublished; actor/target facts and HTTP result recovery passed")
}
