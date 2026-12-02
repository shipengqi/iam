package mq_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/mq"
)

func TestDomainChangeRoundTrip(t *testing.T) {
	want := mq.DomainChange{
		Action: "user.create", ActorID: "u_admin", IdentityTenantID: "t_identity",
		OperationID: "op_1", Outcome: "committed", Affected: []string{"u_new", "org_1"},
		Version: 7, Reload: true, TenantID: "t_target",
	}
	payload, err := mq.EncodeDomainChange(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := mq.DecodeDomainChange(payload, "")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip = %+v, want %+v", got, want)
	}
}

func TestDomainChangeEncodeDefaultsOutcome(t *testing.T) {
	payload, err := mq.EncodeDomainChange(mq.DomainChange{
		Action: "user.create", TenantID: "t_1", Version: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(payload, &raw); err != nil {
		t.Fatal(err)
	}
	if raw["outcome"] != "committed" {
		t.Fatalf("outcome = %v, want committed", raw["outcome"])
	}
	got, err := mq.DecodeDomainChange(payload, "")
	if err != nil || got.Outcome != "committed" {
		t.Fatalf("decode = %+v, err=%v", got, err)
	}
}

func TestDomainChangeDecodesLegacyPayload(t *testing.T) {
	// 历史 outbox 行没有 reload / tenant_id / outcome 字段。
	legacy := json.RawMessage(`{"action":"user.create","actor_id":"u_admin","identity_tenant_id":"t_1","operation_id":"op_1","affected":["u_new"],"version":7}`)
	got, err := mq.DecodeDomainChange(legacy, "t_envelope")
	if err != nil {
		t.Fatal(err)
	}
	if got.TenantID != "t_envelope" || got.Outcome != "committed" || got.Reload {
		t.Fatalf("legacy defaults = %+v", got)
	}
	if got.Action != "user.create" || got.Version != 7 || len(got.Affected) != 1 || got.Affected[0] != "u_new" {
		t.Fatalf("legacy fields lost: %+v", got)
	}
}

func TestDomainChangeValidation(t *testing.T) {
	if _, err := mq.EncodeDomainChange(mq.DomainChange{TenantID: "t_1"}); !errors.Is(err, mq.ErrDomainChangeFields) {
		t.Fatalf("missing action should fail, got %v", err)
	}
	if _, err := mq.EncodeDomainChange(mq.DomainChange{Action: "a"}); !errors.Is(err, mq.ErrDomainChangeFields) {
		t.Fatalf("missing tenant should fail, got %v", err)
	}
	if _, err := mq.DecodeDomainChange(json.RawMessage(`{"action":"a"}`), ""); !errors.Is(err, mq.ErrDomainChangeFields) {
		t.Fatalf("decode without tenant should fail, got %v", err)
	}
	if _, err := mq.DecodeDomainChange(json.RawMessage(`{`), "t_1"); err == nil {
		t.Fatal("invalid JSON should fail")
	}
}
