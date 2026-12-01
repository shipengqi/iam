package handler_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"golang.org/x/crypto/bcrypt"
)

// TestF1ProductionAuditFromLogin drives a separately running formal auth and
// worker pair. It proves that a real login produces a durable outbox fact,
// that the worker relay publishes it with a confirmation, and that the audit
// row carries the trusted actor, tenant, action and outcome.
func TestF1ProductionAuditFromLogin(t *testing.T) {
	base := os.Getenv("F1_AUTH_URL")
	if base == "" {
		t.Skip("F1_AUTH_URL requires a separately running production auth")
	}
	gdb, _, tenant, user := dbtest.New(t)
	password := "F1-secure!Password1"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := gdb.Model(&domain.User{}).Where("id = ?", user).Updates(map[string]any{
		"password_hash": string(hash), "email": user + "@example.test", "display_name": "F1 Production",
	}).Error; err != nil {
		t.Fatal(err)
	}

	loginBody, _ := json.Marshal(map[string]string{"identifier": user, "password": password})
	req, _ := http.NewRequest("POST", strings.TrimRight(base, "/")+"/api/v1/sso/login", bytes.NewReader(loginBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", tenant)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status=%d body=%s", resp.StatusCode, body)
	}

	deadline := time.Now().Add(20 * time.Second)
	var audit domain.AuditLog
	for {
		err = gdb.Where("tenant_id = ? AND action = ? AND actor_id = ?", tenant, "login", user).
			Order("id DESC").First(&audit).Error
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit row not delivered: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	var metadata struct {
		Outcome string `json:"outcome"`
	}
	if err := json.Unmarshal([]byte(audit.Metadata), &metadata); err != nil || metadata.Outcome != "success" {
		t.Fatalf("audit metadata = %s err=%v", audit.Metadata, err)
	}
	if audit.Target != user || audit.Hash == "" {
		t.Fatalf("audit row lost actor/target/hash: %+v", audit)
	}

	var row uow.Outbox
	if err := gdb.First(&row, "id = ?", audit.EventID).Error; err != nil {
		t.Fatal("audit event has no committed outbox row:", err)
	}
	if row.PublishedAt == nil || row.TenantID != tenant {
		t.Fatalf("outbox state = %+v", row)
	}
	var envelope struct {
		ID       string `json:"id"`
		TenantID string `json:"tenant_id"`
		Type     string `json:"type"`
	}
	if err := json.Unmarshal([]byte(row.EventJSON), &envelope); err != nil ||
		envelope.ID != audit.EventID || envelope.TenantID != tenant || envelope.Type != "audit.logged" {
		t.Fatalf("envelope = %+v err=%v", envelope, err)
	}
	// Replaying the same event must
	// not duplicate the audit row.
	var countBefore int64
	_ = gdb.Model(&domain.AuditLog{}).Where("event_id = ?", audit.EventID).Count(&countBefore).Error
	var replay uow.Outbox
	if err := gdb.First(&replay, "id = ?", audit.EventID).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Create(&domain.AuditLog{
		TenantID: replay.TenantID, EventID: replay.ID, ActorID: audit.ActorID,
		Action: audit.Action, Target: audit.Target, Hash: audit.Hash,
	}).Error; err == nil {
		t.Fatal("duplicate event_id must be rejected by the audit index")
	}
	var countAfter int64
	_ = gdb.Model(&domain.AuditLog{}).Where("event_id = ?", audit.EventID).Count(&countAfter).Error
	if countAfter != countBefore {
		t.Fatalf("duplicate audit rows: %d -> %d", countBefore, countAfter)
	}
	t.Log("real login produced a confirmed outbox event and one audit row with trusted actor/target/outcome")
}
