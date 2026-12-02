package mq_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/mq"
)

func TestNewEventRequiredFields(t *testing.T) {
	valid := mq.EventSpec{Type: mq.EventAuditLogged, TenantID: "t_1", Payload: json.RawMessage(`{}`)}
	cases := []struct {
		name string
		spec mq.EventSpec
		want error
	}{
		{"missing type", func() mq.EventSpec { s := valid; s.Type = ""; return s }(), mq.ErrEventFields},
		{"missing tenant", func() mq.EventSpec { s := valid; s.TenantID = ""; return s }(), mq.ErrEventFields},
		{"invalid payload", func() mq.EventSpec { s := valid; s.Payload = json.RawMessage(`{`); return s }(), mq.ErrEventPayload},
		{"durable without ID", func() mq.EventSpec { s := valid; s.Durable = true; return s }(), mq.ErrEventIDRequired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := mq.NewEvent(tc.spec); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestNewEventNormalizesTimeToUTC(t *testing.T) {
	zone := time.FixedZone("UTC+8", 8*60*60)
	local := time.Date(2026, 12, 2, 20, 30, 0, 0, zone)
	event, err := mq.NewEvent(mq.EventSpec{
		Type: mq.EventAuditLogged, TenantID: "t_1", OccurredAt: local,
	})
	if err != nil {
		t.Fatal(err)
	}
	if event.OccurredAt.Location() != time.UTC {
		t.Fatalf("location = %v, want UTC", event.OccurredAt.Location())
	}
	if !event.OccurredAt.Equal(local) {
		t.Fatalf("occurred_at = %v, want %v", event.OccurredAt, local)
	}
	if event.ID == "" {
		t.Fatal("envelope must always carry an ID")
	}
}

func TestNewEventStableIDs(t *testing.T) {
	at := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	spec := mq.EventSpec{
		Type: mq.EventAuditLogged, TenantID: "t_1", Version: 3,
		Payload: json.RawMessage(`{"action":"login"}`), OccurredAt: at,
	}
	first, err := mq.NewEvent(spec)
	if err != nil {
		t.Fatal(err)
	}
	// A fresh construction (a restart, a replay) of the same envelope facts
	// must not recycle or reshuffle identity.
	second, err := mq.NewEvent(spec)
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == "" || first.ID != second.ID {
		t.Fatalf("unstable IDs: %q vs %q", first.ID, second.ID)
	}

	changed := spec
	changed.Payload = json.RawMessage(`{"action":"delete"}`)
	other, err := mq.NewEvent(changed)
	if err != nil {
		t.Fatal(err)
	}
	if other.ID == first.ID {
		t.Fatal("different envelope content must not share an ID")
	}

	// Durable producers pass an explicit ID; the constructor must preserve it
	// instead of substituting a derived one.
	durable := spec
	durable.ID = "outbox_123"
	durable.Durable = true
	kept, err := mq.NewEvent(durable)
	if err != nil {
		t.Fatal(err)
	}
	if kept.ID != durable.ID {
		t.Fatalf("explicit ID = %q, want %q", kept.ID, durable.ID)
	}

	a, err := mq.NewID()
	if err != nil {
		t.Fatal(err)
	}
	b, err := mq.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if a == "" || b == "" || a == b {
		t.Fatalf("durable IDs must be unique: %q %q", a, b)
	}
}
