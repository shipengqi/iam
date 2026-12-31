package repository_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/secret"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type auditSQLState struct {
	mu           sync.Mutex
	versionBumps int
	actions      []string
	topics       []string
}

var auditDriverSeq atomic.Int64

func newAuditRecordingStore(t *testing.T) (*db.Store, *auditSQLState) {
	t.Helper()
	state := &auditSQLState{}
	name := fmt.Sprintf("repo_audit_fake_%d", auditDriverSeq.Add(1))
	sql.Register(name, &auditFakeDriver{state: state})
	sqlDB, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	gdb, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	return db.New(gdb), state
}

type auditFakeDriver struct{ state *auditSQLState }

func (d *auditFakeDriver) Open(string) (driver.Conn, error) {
	return &auditFakeConn{state: d.state}, nil
}

type auditFakeConn struct{ state *auditSQLState }

func (c *auditFakeConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("not implemented")
}
func (c *auditFakeConn) Close() error              { return nil }
func (c *auditFakeConn) Begin() (driver.Tx, error) { return auditFakeTx{}, nil }
func (c *auditFakeConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return auditFakeTx{}, nil
}

type auditFakeTx struct{}

func (auditFakeTx) Commit() error   { return nil }
func (auditFakeTx) Rollback() error { return nil }

func (c *auditFakeConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	q := strings.ToLower(query)
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if strings.Contains(q, `update "tenants"`) && strings.Contains(q, "policy_version + 1") {
		c.state.versionBumps++
	}
	if strings.Contains(q, `insert into "outbox_events"`) {
		for _, a := range args {
			s, ok := a.Value.(string)
			if !ok {
				continue
			}
			if s == "audit" || s == "policy" {
				c.state.topics = append(c.state.topics, s)
			} else if strings.HasPrefix(s, "{") && strings.Contains(s, `"type"`) {
				var ev mq.Event
				if json.Unmarshal([]byte(s), &ev) == nil {
					if dc, err := mq.DecodeDomainChange(ev.Payload, ev.TenantID); err == nil {
						c.state.actions = append(c.state.actions, dc.Action)
					}
				}
			}
		}
	}
	return driver.RowsAffected(1), nil
}

func (c *auditFakeConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	q := strings.ToLower(query)
	if strings.Contains(q, `from "tenants"`) {
		if strings.Contains(q, `select "policy_version"`) {
			return &auditSingleRow{cols: []string{"policy_version"}, vals: []driver.Value{int64(1)}}, nil
		}
		return &auditSingleRow{cols: []string{"id", "policy_version"}, vals: []driver.Value{"t_1", int64(1)}}, nil
	}
	if strings.Contains(q, `from "orgs"`) {
		if strings.Contains(q, "count(") {
			return &auditSingleRow{cols: []string{"count"}, vals: []driver.Value{int64(0)}}, nil
		}
		if strings.Contains(q, `id = $`) || strings.Contains(q, `id = ?`) {
			return &auditSingleRow{
				cols: []string{"id", "tenant_id", "parent_id", "path", "name", "code", "status"},
				vals: []driver.Value{"org_1", "t_1", "org_root", "/org_root/org_1", "Org 1", "org1", "active"},
			}, nil
		}
	}
	if strings.Contains(q, `from "abac_policies"`) {
		return &auditSingleRow{
			cols: []string{"id", "tenant_id", "name", "effect", "resource", "action", "condition_json", "enabled"},
			vals: []driver.Value{"abac_1", "t_1", "Owner", "allow", "/orders", "get", "{}", true},
		}, nil
	}
	if strings.Contains(q, `from "users"`) {
		return &auditSingleRow{
			cols: []string{"id", "tenant_id", "status", "version", "credential_version"},
			vals: []driver.Value{"u_1", "t_1", "active", int64(1), int64(1)},
		}, nil
	}
	return &auditEmptyRows{}, nil
}

func TestABACServiceWritesAuditAndPolicyOutboxWithoutBroker(t *testing.T) {
	store, state := newAuditRecordingStore(t)
	ctx := domain.WithUser(domain.WithTenant(context.Background(), "t_1"), "u_admin")
	svc := service.NewABACService(repository.NewGormABACPolicyStore(store))
	input := service.ABACPolicyInput{Effect: "allow", Resource: "/orders", Action: "get"}
	if _, err := svc.Create(ctx, input); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Update(ctx, "abac_1", input); err != nil {
		t.Fatal(err)
	}
	if err := svc.Delete(ctx, "abac_1"); err != nil {
		t.Fatal(err)
	}
	if state.versionBumps != 3 || len(state.actions) != 6 || len(state.topics) != 6 {
		t.Fatalf("bumps=%d actions=%v topics=%v, want three audit/policy pairs", state.versionBumps, state.actions, state.topics)
	}
	for i, action := range []string{"abac_policy.create", "abac_policy.update", "abac_policy.delete"} {
		for j := 0; j < 2; j++ {
			if state.actions[2*i+j] != action {
				t.Fatalf("actions=%v, want paired %s", state.actions, action)
			}
		}
		if state.topics[2*i] == state.topics[2*i+1] ||
			(state.topics[2*i] != "audit" && state.topics[2*i] != "policy") ||
			(state.topics[2*i+1] != "audit" && state.topics[2*i+1] != "policy") {
			t.Fatalf("topics=%v, want one audit and one policy per write", state.topics)
		}
	}
}

func TestUserAccountWritesAuditOutboxWithoutBroker(t *testing.T) {
	store, state := newAuditRecordingStore(t)
	ctx := domain.WithUser(domain.WithTenant(context.Background(), "t_1"), "u_admin")
	deps := testsupport.UserServiceDeps(repository.NewGormUserRepository(store), repository.NewGormOrgRepository(store), nil)
	account := service.NewUserAccount(service.UserAccountDeps{
		Repo: deps.Repo, Revocation: deps.Revocation, Clearer: deps.LockoutClearer, Transaction: deps.Transaction,
	})
	if _, err := account.Apply(ctx, "u_1", service.AccountChange{
		Action: "user.suspended",
		Prepare: func(_ context.Context, u *domain.User) (bool, error) {
			u.Status = domain.AccountSuspended
			return false, nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := account.Remove(ctx, "u_1"); err != nil {
		t.Fatal(err)
	}
	if state.versionBumps != 0 || len(state.actions) != 2 || len(state.topics) != 2 ||
		state.actions[0] != "user.suspended" || state.actions[1] != "user.delete" ||
		state.topics[0] != "audit" || state.topics[1] != "audit" {
		t.Fatalf("bumps=%d actions=%v topics=%v, want two audit facts without policy bump", state.versionBumps, state.actions, state.topics)
	}
}

type auditSingleRow struct {
	cols []string
	vals []driver.Value
	done bool
}

func (r *auditSingleRow) Columns() []string { return r.cols }
func (r *auditSingleRow) Close() error      { return nil }
func (r *auditSingleRow) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	copy(dest, r.vals)
	return nil
}

type auditEmptyRows struct{}

func (*auditEmptyRows) Columns() []string         { return []string{"id"} }
func (*auditEmptyRows) Close() error              { return nil }
func (*auditEmptyRows) Next([]driver.Value) error { return io.EOF }

// TestIdPSCIMTokenAndWebhookWritesCommitAuditWithoutPolicyBump verifies that
// IdP, SCIM Token, and Webhook mutations commit durable domain audit facts
// through uow.Record without bumping tenants.policy_version (ADR-0010/0011).
func TestIdPSCIMTokenAndWebhookWritesCommitAuditWithoutPolicyBump(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", secret.DevKeyBase64)
	store, state := newAuditRecordingStore(t)
	ctx := domain.WithUser(domain.WithTenant(context.Background(), "t_1"), "u_admin")
	now := time.Now().UTC()

	idpRepo := repository.NewGormIdentityProviderRepository(store)
	if err := idpRepo.Create(ctx, &domain.IdentityProvider{ID: "idp_1", TenantID: "t_1", Key: "corp", Type: "oidc", Name: "Corp", Config: `{}`, Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := idpRepo.Update(ctx, "corp", "Corp2", `{}`, "active"); err != nil {
		t.Fatal(err)
	}
	if err := idpRepo.Delete(ctx, "corp"); err != nil {
		t.Fatal(err)
	}

	scimRepo := repository.NewGormSCIMTokenRepository(store)
	if err := scimRepo.Create(ctx, &domain.SCIMToken{ID: "tok_1", TenantID: "t_1", Name: "ci", TokenHash: "h1"}); err != nil {
		t.Fatal(err)
	}
	if err := scimRepo.Revoke(ctx, "tok_1"); err != nil {
		t.Fatal(err)
	}
	// Touch is high-frequency auth bookkeeping, not an admin audit fact.
	if err := scimRepo.Touch(ctx, "tok_1"); err != nil {
		t.Fatal(err)
	}

	whRepo := repository.NewGormWebhookRepository(store)
	if err := whRepo.Create(ctx, &domain.Webhook{ID: "wh_1", TenantID: "t_1", URL: "https://hooks.example.com", Events: `["*"]`, Secret: "enc", Status: repository.WebhookStatusActive, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := whRepo.Update(ctx, &domain.Webhook{ID: "wh_1", TenantID: "t_1", URL: "https://hooks.example.com", Events: `["*"]`, Status: repository.WebhookStatusInactive}); err != nil {
		t.Fatal(err)
	}
	if err := whRepo.Delete(ctx, "wh_1"); err != nil {
		t.Fatal(err)
	}

	if state.versionBumps != 0 {
		t.Fatalf("non-policy repos bumped policy_version %d times, want 0", state.versionBumps)
	}
	want := []string{
		"idp.create", "idp.update", "idp.delete",
		"scim_token.create", "scim_token.revoke",
		"webhook.create", "webhook.update", "webhook.delete",
	}
	if len(state.actions) != len(want) {
		t.Fatalf("audit actions = %v, want %v", state.actions, want)
	}
	for i := range want {
		if state.actions[i] != want[i] {
			t.Fatalf("action[%d] = %q, want %q (all=%v)", i, state.actions[i], want[i], state.actions)
		}
		if state.topics[i] != "audit" {
			t.Fatalf("topic[%d] = %q, want audit", i, state.topics[i])
		}
	}
}

// TestOrgServiceCreateAndMFAPolicyEmitSinglePolicyBumpWithGormRepo proves
// end-to-end through OrgService + GormOrgRepository + uow.Store that nested
// repository UoWs coalesce into 1 policy_version bump and 1 audit+policy pair
// carrying the service's domain action.
func TestOrgServiceCreateAndMFAPolicyEmitSinglePolicyBumpWithGormRepo(t *testing.T) {
	store, state := newAuditRecordingStore(t)
	ctx := domain.WithUser(domain.WithTenant(context.Background(), "t_1"), "u_admin")
	svc := service.NewOrgService(repository.NewGormOrgRepository(store), uow.New(store), testsupport.TenantWideScope{})

	if _, err := svc.Create(ctx, service.OrgCreateInput{Name: "总部", Code: "hq"}); err != nil {
		t.Fatal(err)
	}
	if state.versionBumps != 1 || len(state.actions) != 2 || state.actions[0] != "org.create" || state.actions[1] != "org.create" {
		t.Fatalf("Create: bumps=%d actions=%v topics=%v, want 1 bump and 2 org.create outbox rows", state.versionBumps, state.actions, state.topics)
	}

	state.versionBumps = 0
	state.actions = nil
	state.topics = nil
	if _, err := svc.UpdateMFAPolicy(ctx, "org_1", domain.OrgMFAPolicy{RequireMFA: true, AllowedFactors: []string{"totp"}}); err != nil {
		t.Fatal(err)
	}
	if state.versionBumps != 1 || len(state.actions) != 2 || state.actions[0] != "org.mfa_policy.update" || state.actions[1] != "org.mfa_policy.update" {
		t.Fatalf("UpdateMFAPolicy: bumps=%d actions=%v topics=%v, want 1 bump and 2 org.mfa_policy.update outbox rows", state.versionBumps, state.actions, state.topics)
	}

	// Move triggers RewritePaths (uow.Change) + Update (uow.Change) inside outer
	// uow.Execute(org.move): all three must coalesce to 1 version bump and 2 outbox rows.
	state.versionBumps = 0
	state.actions = nil
	state.topics = nil
	if _, err := svc.Move(ctx, "org_1", ""); err != nil {
		t.Fatal(err)
	}
	if state.versionBumps != 1 || len(state.actions) != 2 || state.actions[0] != "org.move" || state.actions[1] != "org.move" {
		t.Fatalf("Move: bumps=%d actions=%v topics=%v, want 1 bump and 2 org.move outbox rows", state.versionBumps, state.actions, state.topics)
	}
}
