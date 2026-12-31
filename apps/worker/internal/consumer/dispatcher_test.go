package consumer_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/worker/internal/consumer"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/deliveryledger"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/sms"
)

type fakeAuditSink struct {
	mu     sync.Mutex
	events []notify.AuditEvent
	err    error
}

func (s *fakeAuditSink) SaveAudit(_ context.Context, e notify.AuditEvent, _ mq.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.events = append(s.events, e)
	return nil
}
func (s *fakeAuditSink) Count() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.events) }

type fakeWebhookStore struct {
	subs []consumer.WebhookSubscription
	err  error
	// lookups records every Subscription resolution so tests can prove the
	// delivery path resolved the subscription instead of trusting the payload.
	lookups []string
}

func (s *fakeWebhookStore) ActiveSubscriptions(context.Context, string) ([]consumer.WebhookSubscription, error) {
	return s.subs, s.err
}

func (s *fakeWebhookStore) Subscription(_ context.Context, tenantID, id string) (consumer.WebhookSubscription, error) {
	s.lookups = append(s.lookups, tenantID+"/"+id)
	if s.err != nil {
		return consumer.WebhookSubscription{}, s.err
	}
	for _, sub := range s.subs {
		if sub.ID == id && sub.TenantID == tenantID {
			return sub, nil
		}
	}
	return consumer.WebhookSubscription{}, consumer.ErrWebhookSubscriptionGone
}

type claimAuditSink struct {
	store deliveryledger.ClaimStore
}

func (s *claimAuditSink) SaveAudit(ctx context.Context, _ notify.AuditEvent, envelope mq.Event) error {
	result, err := deliveryledger.ClaimEvent(ctx, s.store, deliveryledger.Claim{
		Envelope: envelope, Topic: "audit", Status: deliveryledger.ReceiptAudited,
	})
	if err != nil {
		return err
	}
	if result.State == deliveryledger.ClaimConflict {
		return deliveryledger.ErrReceiptConflict
	}
	return nil
}

func newTestDeliverySink() *fakeDeliverySink {
	return &fakeDeliverySink{store: &fakeClaimStore{receipts: map[string]deliveryledger.ConsumerReceipt{}}}
}

type fakeDeliverySink struct {
	store   deliveryledger.ClaimStore
	events  []mq.Event
	marked  int
	pending int64
}

func (s *fakeDeliverySink) Plan(ctx context.Context, event mq.Event, targets []deliveryledger.DeliveryTarget) ([]deliveryledger.DeliveryRecord, error) {
	s.events = append(s.events, event)
	result, err := deliveryledger.ClaimEvent(ctx, s.store, deliveryledger.Claim{
		Envelope: event, Topic: event.Type, Status: deliveryledger.ReceiptDelivering,
	})
	if err != nil {
		return nil, err
	}
	if result.State == deliveryledger.ClaimConflict {
		return nil, deliveryledger.ErrReceiptConflict
	}
	due := make([]deliveryledger.DeliveryRecord, 0, len(targets))
	for _, target := range targets {
		due = append(due, deliveryledger.DeliveryRecord{
			ID:       "rec_" + result.EventID + "_" + target.TargetKey,
			TenantID: event.TenantID, EventID: result.EventID,
			Kind: target.Kind, TargetKey: target.TargetKey, Target: target.Target,
			Status: deliveryledger.DeliveryPending,
		})
	}
	return due, nil
}

func (s *fakeDeliverySink) Mark(_ context.Context, _ deliveryledger.DeliveryRecord, status string, _ error) error {
	s.marked++
	if status == deliveryledger.DeliveryFailed || status == deliveryledger.DeliveryUnknown {
		s.pending = 1
	}
	return nil
}

func (s *fakeDeliverySink) Pending(context.Context, string, string) (int64, error) {
	return s.pending, nil
}

type recordedMark struct {
	record deliveryledger.DeliveryRecord
	status string
	err    error
}

type recordingDeliverySink struct {
	due     []deliveryledger.DeliveryRecord
	plans   [][]deliveryledger.DeliveryTarget
	marks   []recordedMark
	pending int64
}

func (s *recordingDeliverySink) Plan(_ context.Context, _ mq.Event, targets []deliveryledger.DeliveryTarget) ([]deliveryledger.DeliveryRecord, error) {
	s.plans = append(s.plans, append([]deliveryledger.DeliveryTarget(nil), targets...))
	return s.due, nil
}

func (s *recordingDeliverySink) Mark(_ context.Context, record deliveryledger.DeliveryRecord, status string, err error) error {
	s.marks = append(s.marks, recordedMark{record: record, status: status, err: err})
	return nil
}

func (s *recordingDeliverySink) Pending(context.Context, string, string) (int64, error) {
	return s.pending, nil
}

// TestDispatchDeliveryCancelsOrphanAndDeliversSiblings 覆盖 CORE-12：
// 失效目标的孤儿记录必须标记为终态并继续投递其他 Webhook，而不是中断整批。
func TestDispatchDeliveryCancelsOrphanAndDeliversSiblings(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	sub := consumer.WebhookSubscription{
		ID: "wh_active", TenantID: "t_1", URL: srv.URL, Secret: "s", Events: []string{"audit.*"},
	}
	activeKey := deliveryledger.NewDeliveryTarget("webhook", sub.ID+"|"+sub.URL).TargetKey
	deliveries := &recordingDeliverySink{due: []deliveryledger.DeliveryRecord{
		{
			ID: "rec_orphan", TenantID: "t_1", EventID: "evt_orphan",
			Kind: "webhook", TargetKey: "stale-target-key", Target: "wh_disabled",
			Status: deliveryledger.DeliveryFailed, Attempts: 1,
		},
		{
			ID: "rec_active", TenantID: "t_1", EventID: "evt_orphan",
			Kind: "webhook", TargetKey: activeKey, Target: sub.ID,
			Status: deliveryledger.DeliveryPending,
		},
	}}
	d := &consumer.Dispatcher{
		Webhooks:   &fakeWebhookStore{subs: []consumer.WebhookSubscription{sub}},
		Deliverer:  consumer.NewDeliverer(srv.Client(), 1, 0),
		Deliveries: deliveries,
	}
	event := mq.Event{
		ID: "evt_orphan", Type: mq.EventAuditLogged, TenantID: "t_1",
		Payload: payload(t, notify.AuditEvent{
			ID: "evt_orphan", TenantID: "t_1", Action: "login", Outcome: "success",
		}),
	}
	if err := d.Handle(context.Background(), event); err != nil {
		t.Fatalf("orphan target must not fail the event: %v", err)
	}
	if hits != 1 {
		t.Fatalf("active sibling webhook hits = %d, want 1", hits)
	}
	if len(deliveries.marks) != 2 {
		t.Fatalf("marks = %+v, want 2", deliveries.marks)
	}
	if deliveries.marks[0].record.ID != "rec_orphan" || deliveries.marks[0].status != deliveryledger.DeliveryCancelled {
		t.Fatalf("orphan mark = %+v, want cancelled", deliveries.marks[0])
	}
	if deliveries.marks[1].record.ID != "rec_active" || deliveries.marks[1].status != deliveryledger.DeliverySucceeded {
		t.Fatalf("active mark = %+v, want succeeded", deliveries.marks[1])
	}
}

// TestDispatchExplicitWebhookGoneCancelsPending 覆盖显式投递的订阅在入队后被
// 停用/删除时，遗留 pending 记录被标记终态并确认事件，而不是永久挂着。
func TestDispatchExplicitWebhookGoneCancelsPending(t *testing.T) {
	deliveries := &recordingDeliverySink{due: []deliveryledger.DeliveryRecord{{
		ID: "rec_pending", TenantID: "t_1", EventID: "evt_explicit_gone",
		Kind: "webhook", TargetKey: "old-key", Target: "wh_gone",
		Status: deliveryledger.DeliveryPending, Attempts: 1,
	}}}
	d := &consumer.Dispatcher{
		Webhooks:   &fakeWebhookStore{},
		Deliverer:  consumer.NewDeliverer(&http.Client{}, 1, 0),
		Deliveries: deliveries,
	}
	delivery := deliveryledger.WebhookDelivery{
		WebhookID: "wh_gone",
		Event:     mq.Event{ID: "inner_1", Type: "webhook.deliver", TenantID: "t_1"},
	}
	event := mq.Event{
		ID: "evt_explicit_gone", Type: mq.EventWebhook, TenantID: "t_1",
		Payload: payload(t, delivery),
	}
	if err := d.Handle(context.Background(), event); err != nil {
		t.Fatalf("gone subscription must be acknowledged: %v", err)
	}
	if len(deliveries.marks) != 1 || deliveries.marks[0].status != deliveryledger.DeliveryCancelled {
		t.Fatalf("marks = %+v, want one cancelled record", deliveries.marks)
	}
	if len(deliveries.plans) != 1 || len(deliveries.plans[0]) != 0 {
		t.Fatalf("remaining webhook targets = %+v, want none", deliveries.plans)
	}
}

func payload(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDispatcherRequiresDeliveryLedgerBeforeSideEffects(t *testing.T) {
	audit := &fakeAuditSink{}
	mailer := &mail.NoopMailer{}
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))
	defer srv.Close()
	d := &consumer.Dispatcher{
		Audit: audit, Mailer: mailer,
		Webhooks: &fakeWebhookStore{subs: []consumer.WebhookSubscription{{
			ID: "wh_1", TenantID: "t_1", URL: srv.URL, Secret: "s", Events: []string{"*"},
		}}},
		Deliverer: consumer.NewDeliverer(srv.Client(), 1, 0),
	}
	for _, event := range []mq.Event{
		{Type: mq.EventAuditLogged, TenantID: "t_1", Payload: payload(t, notify.AuditEvent{Action: "login"})},
		{Type: mq.EventNotification, TenantID: "t_1", Payload: payload(t, notify.Notification{TenantID: "t_1", Channel: "email", To: "a@example.com"})},
		{Type: mq.EventWebhook, TenantID: "t_1", Payload: payload(t, deliveryledger.WebhookDelivery{WebhookID: "wh_1", Event: mq.Event{Type: mq.EventWebhook}})},
	} {
		if err := d.Handle(context.Background(), event); err == nil || !strings.Contains(err.Error(), "delivery store") {
			t.Errorf("event %s missing ledger error: %v", event.Type, err)
		}
	}
	if audit.Count() != 0 || mailer.Count() != 0 || hits != 0 {
		t.Fatalf("side effects without ledger: audits=%d mails=%d webhooks=%d", audit.Count(), mailer.Count(), hits)
	}
}

func TestExplicitWebhookChangedSubscriptionCancelsPending(t *testing.T) {
	sink := &recordingDeliverySink{due: []deliveryledger.DeliveryRecord{{
		ID: "dr_old", TargetKey: "old_key", Target: "wh_1", Status: deliveryledger.DeliveryPending,
	}}}
	d := &consumer.Dispatcher{
		Deliveries: sink,
		Webhooks: &fakeWebhookStore{subs: []consumer.WebhookSubscription{{
			ID: "wh_1", TenantID: "t_1", Events: []string{"audit.*"},
		}}},
		Deliverer: consumer.NewDeliverer(nil, 1, 0),
	}
	event := mq.Event{ID: "evt_changed", Type: mq.EventWebhook, TenantID: "t_1", Payload: payload(t, deliveryledger.WebhookDelivery{
		WebhookID: "wh_1", Event: mq.Event{Type: mq.EventWebhook},
	})}
	if err := d.Handle(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if len(sink.plans) != 1 || len(sink.plans[0]) != 0 || len(sink.marks) != 1 || sink.marks[0].status != deliveryledger.DeliveryCancelled {
		t.Fatalf("stale target not settled: plans=%+v marks=%+v", sink.plans, sink.marks)
	}
}

func TestDispatchAuditAndFanoutWebhook(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()

	audit := &fakeAuditSink{}
	store := &fakeWebhookStore{subs: []consumer.WebhookSubscription{{
		ID: "wh_1", TenantID: "t_1", URL: srv.URL, Secret: "s", Events: []string{"audit.*"},
	}}}
	d := &consumer.Dispatcher{Deliveries: newTestDeliverySink(),
		Audit: audit, Webhooks: store,
		Deliverer: consumer.NewDeliverer(srv.Client(), 1, 0),
	}
	event := mq.Event{
		Type: mq.EventAuditLogged, TenantID: "t_1", Payload: payload(t, notify.AuditEvent{
			ID: "a_1", Action: "login", Outcome: "success",
		}),
	}
	if err := d.Handle(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if audit.Count() != 1 || audit.events[0].TenantID != "t_1" || audit.events[0].ID != "a_1" {
		t.Fatalf("audit events = %+v", audit.events)
	}
	if hits != 1 {
		t.Fatalf("webhook hits = %d", hits)
	}
}

// TestDispatchAuditWithoutIDKeepsDeliveryReceiptIdentity 覆盖 CORE-11：
// 无 ID 的审计事件先落审计收据，再进投递计划。推导 ID 只用于查询，
// 不能回写进指纹输入，否则共享收据会被判冲突并丢弃 Webhook。
func TestDispatchAuditWithoutIDKeepsDeliveryReceiptIdentity(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	claims := &fakeClaimStore{receipts: map[string]deliveryledger.ConsumerReceipt{}}
	deliveries := &fakeDeliverySink{store: claims}
	webhooks := &fakeWebhookStore{subs: []consumer.WebhookSubscription{{
		ID: "wh_1", TenantID: "t_1", URL: srv.URL, Secret: "s", Events: []string{"audit.*"},
	}}}
	d := &consumer.Dispatcher{
		Audit:      &claimAuditSink{store: claims},
		Webhooks:   webhooks,
		Deliverer:  consumer.NewDeliverer(srv.Client(), 1, 0),
		Deliveries: deliveries,
	}
	event := mq.Event{
		Type: mq.EventAuditLogged, TenantID: "t_1",
		Payload: payload(t, notify.AuditEvent{
			ID: "a_1", Action: "login", Outcome: "success",
		}),
		OccurredAt: time.Now().UTC(),
	}
	if err := d.Handle(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if hits != 1 || deliveries.marked != 1 {
		t.Fatalf("webhook hits=%d marked=%d", hits, deliveries.marked)
	}
	if claims.conflicts != 0 {
		t.Fatalf("receipt conflicts = %d", claims.conflicts)
	}
	if len(deliveries.events) != 1 || deliveries.events[0].ID != "" {
		t.Fatalf("delivery plan envelope = %+v, ID must stay empty for fallback fingerprint", deliveries.events)
	}
	if len(claims.receipts) != 1 {
		t.Fatalf("receipts = %d, want one shared audit/delivery receipt", len(claims.receipts))
	}
	for _, receipt := range claims.receipts {
		if receipt.Status == deliveryledger.ReceiptConflict {
			t.Fatalf("receipt = %+v", receipt)
		}
	}
}

func TestDispatchDomainChangeAsAudit(t *testing.T) {
	audit := &fakeAuditSink{}
	d := &consumer.Dispatcher{Deliveries: newTestDeliverySink(), Audit: audit}
	event := mq.Event{
		ID: "evt_uow_1", Type: "domain.changed", TenantID: "t_1",
		Payload: payload(t, map[string]any{
			"action": "user.create", "actor_id": "u_admin", "identity_tenant_id": "t_1",
			"operation_id": "op_1", "outcome": "committed",
			"affected": []string{"u_new"}, "version": int64(7),
		}),
		OccurredAt: time.Now().UTC(),
	}
	if err := d.Handle(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if audit.Count() != 1 {
		t.Fatalf("audit count = %d", audit.Count())
	}
	got := audit.events[0]
	if got.ID != "evt_uow_1" || got.ActorID != "u_admin" || got.Action != "user.create" ||
		got.Resource != "u_new" || got.Outcome != "committed" || got.TenantID != "t_1" {
		t.Fatalf("audit = %+v", got)
	}
	if got.Details["identity_tenant_id"] != "t_1" || got.Details["operation_id"] != "op_1" {
		t.Fatalf("details = %+v", got.Details)
	}
}

// TestDispatchPolicyChangeAuditFact proves the worker projects the audit fact
// that CORE-10 adds to policy-changing UoW transactions: reload=true events on
// the audit topic still produce exactly one audit row.
func TestDispatchPolicyChangeAuditFact(t *testing.T) {
	encoded, err := mq.EncodeDomainChange(mq.DomainChange{
		Action: "rbac.grant", ActorID: "u_admin", IdentityTenantID: "t_1",
		OperationID: "op_grant", Affected: []string{"role_1"}, Version: 12,
		Reload: true, TenantID: "t_1",
	})
	if err != nil {
		t.Fatal(err)
	}
	audit := &fakeAuditSink{}
	d := &consumer.Dispatcher{Deliveries: newTestDeliverySink(), Audit: audit}
	event := mq.Event{
		ID: "evt_policy_audit", Type: mq.EventDomainChanged, TenantID: "t_1",
		Payload: encoded, OccurredAt: time.Now().UTC(),
	}
	if err := d.Handle(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if audit.Count() != 1 {
		t.Fatalf("audit count = %d", audit.Count())
	}
	got := audit.events[0]
	if got.ID != "evt_policy_audit" || got.Action != "rbac.grant" || got.ActorID != "u_admin" ||
		got.Resource != "role_1" || got.TenantID != "t_1" {
		t.Fatalf("audit = %+v", got)
	}
	if got.Details["policy_version"] != int64(12) {
		t.Fatalf("policy_version = %v", got.Details["policy_version"])
	}
}

func TestDispatchDomainChangeDetailsFromCodecAndLegacy(t *testing.T) {
	encoded, err := mq.EncodeDomainChange(mq.DomainChange{
		Action: "user.create", ActorID: "u_admin", IdentityTenantID: "t_1",
		OperationID: "op_1", Affected: []string{"u_new"}, Version: 7,
		Reload: false, TenantID: "t_1",
	})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		payload json.RawMessage
	}{
		{name: "producer codec", payload: encoded},
		{
			name:    "legacy outbox row",
			payload: json.RawMessage(`{"action":"user.create","actor_id":"u_admin","identity_tenant_id":"t_1","operation_id":"op_1","affected":["u_new"],"version":7}`),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			audit := &fakeAuditSink{}
			d := &consumer.Dispatcher{Deliveries: newTestDeliverySink(), Audit: audit}
			event := mq.Event{
				ID: "evt_codec_1", Type: mq.EventDomainChanged, TenantID: "t_1",
				Payload: tt.payload, OccurredAt: time.Now().UTC(),
			}
			if err := d.Handle(context.Background(), event); err != nil {
				t.Fatal(err)
			}
			if audit.Count() != 1 {
				t.Fatalf("audit count = %d", audit.Count())
			}
			got := audit.events[0]
			wantDetails := map[string]any{
				"policy_version":     int64(7),
				"identity_tenant_id": "t_1",
				"operation_id":       "op_1",
			}
			if len(got.Details) != len(wantDetails) {
				t.Fatalf("details = %+v, want %+v", got.Details, wantDetails)
			}
			for key, want := range wantDetails {
				if got.Details[key] != want {
					t.Fatalf("details[%q] = %v, want %v", key, got.Details[key], want)
				}
			}
			if got.Outcome != "committed" || got.Resource != "u_new" || got.Action != "user.create" {
				t.Fatalf("audit = %+v", got)
			}
		})
	}
}

func TestDispatchNotification(t *testing.T) {
	mailer := &mail.NoopMailer{}
	d := &consumer.Dispatcher{Deliveries: newTestDeliverySink(), Mailer: mailer}
	note := notify.Notification{
		TenantID: "t_1", Channel: "email", To: "a@example.com", Subject: "Welcome", Template: "welcome",
		Data: map[string]string{"body": "hello"},
	}
	if err := d.Handle(context.Background(), mq.Event{Type: mq.EventNotification, Payload: payload(t, note)}); err != nil {
		t.Fatal(err)
	}
	if mailer.Count() != 1 || mailer.Messages[0].Body != "hello" {
		t.Fatalf("mails = %+v", mailer.Messages)
	}
}

// TestDispatchNotificationNeverFansOutToWebhooks 守护 R10：通知事件含收件人、
// 正文/验证码等敏感内容，即使订阅包含 * 也只能走通知渠道，绝不能进入 Webhook fanout。
func TestDispatchNotificationNeverFansOutToWebhooks(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))
	defer srv.Close()

	mailer := &mail.NoopMailer{}
	d := &consumer.Dispatcher{Deliveries: newTestDeliverySink(),
		Mailer: mailer,
		Webhooks: &fakeWebhookStore{subs: []consumer.WebhookSubscription{{
			ID: "wh_1", TenantID: "t_1", URL: srv.URL, Secret: "s", Events: []string{"*"},
		}}},
		Deliverer: consumer.NewDeliverer(srv.Client(), 1, 0),
	}
	note := notify.Notification{
		TenantID: "t_1", Channel: "email", To: "a@example.com", Subject: "Reset code",
		Template: "reset", Data: map[string]string{"code": "123456"},
	}
	if err := d.Handle(context.Background(), mq.Event{Type: mq.EventNotification, Payload: payload(t, note)}); err != nil {
		t.Fatal(err)
	}
	if mailer.Count() != 1 {
		t.Fatalf("mails = %d, want 1", mailer.Count())
	}
	if hits != 0 {
		t.Fatalf("notification leaked to webhook: hits = %d", hits)
	}
}

// TestDispatchRejectsNonWebhookEventTypes 守护 R10：未纳入 Webhook fanout 的事件
// 类型不会被投递到任何订阅，也不会被静默当作成功。
func TestDispatchRejectsNonWebhookEventTypes(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))
	defer srv.Close()

	d := &consumer.Dispatcher{Deliveries: newTestDeliverySink(),
		Webhooks: &fakeWebhookStore{subs: []consumer.WebhookSubscription{{
			ID: "wh_1", TenantID: "t_1", URL: srv.URL, Secret: "s", Events: []string{"*"},
		}}},
		Deliverer: consumer.NewDeliverer(srv.Client(), 1, 0),
	}
	for _, eventType := range []string{mq.EventPolicyChanged, "user.changed", "branding.changed", "jwks.rotated"} {
		err := d.Handle(context.Background(), mq.Event{Type: eventType, TenantID: "t_1", Payload: json.RawMessage(`{}`)})
		if err == nil {
			t.Errorf("event %s: expected unsupported error", eventType)
		}
	}
	if hits != 0 {
		t.Fatalf("unsupported events reached webhook: hits = %d", hits)
	}
}

// TestDispatchDomainChangeFansOutWebhook 覆盖 domain.changed 的通用 fanout：
// 审计投影后按订阅事件过滤并投递，未订阅的订阅不触达。
func TestDispatchDomainChangeFansOutWebhook(t *testing.T) {
	var hits int
	var gotEvent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		gotEvent = r.Header.Get("X-IAM-Event")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	audit := &fakeAuditSink{}
	d := &consumer.Dispatcher{Deliveries: newTestDeliverySink(),
		Audit: audit,
		Webhooks: &fakeWebhookStore{subs: []consumer.WebhookSubscription{
			{ID: "wh_domain", TenantID: "t_1", URL: srv.URL, Secret: "s", Events: []string{mq.EventDomainChanged}},
			{ID: "wh_audit", TenantID: "t_1", URL: srv.URL, Secret: "s", Events: []string{mq.EventAuditLogged}},
		}},
		Deliverer: consumer.NewDeliverer(srv.Client(), 1, 0),
	}
	encoded, err := mq.EncodeDomainChange(mq.DomainChange{
		Action: "rbac.grant", ActorID: "u_admin", IdentityTenantID: "t_1",
		Affected: []string{"role_1"}, Version: 3, Reload: true, TenantID: "t_1",
	})
	if err != nil {
		t.Fatal(err)
	}
	event := mq.Event{ID: "evt_domain_1", Type: mq.EventDomainChanged, TenantID: "t_1", Payload: encoded, OccurredAt: time.Now().UTC()}
	if err := d.Handle(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if audit.Count() != 1 {
		t.Fatalf("audit count = %d, want 1", audit.Count())
	}
	if hits != 1 || gotEvent != mq.EventDomainChanged {
		t.Fatalf("hits=%d event=%q, want one domain.changed delivery", hits, gotEvent)
	}
}

func TestDispatchSMSNotification(t *testing.T) {
	sender := &sms.NoopSender{}
	d := &consumer.Dispatcher{Deliveries: newTestDeliverySink(), SMS: sender}
	note := notify.Notification{
		TenantID: "t_1", Channel: "sms", To: "13800138000", Template: "SMS_001",
		Data: map[string]string{"sign_name": "IAM", "params": `{"code":"654321"}`},
	}
	if err := d.Handle(context.Background(), mq.Event{Type: mq.EventNotification, Payload: payload(t, note)}); err != nil {
		t.Fatal(err)
	}
	if sender.Count() != 1 || sender.Messages[0].Params["code"] != "654321" {
		t.Fatalf("sms = %+v", sender.Messages)
	}
}

// TestDispatchWebhookDelivery 覆盖显式测试投递：载荷只带订阅 ID，
// worker 从订阅存储取 URL 与密钥后签名投递。
func TestDispatchWebhookDelivery(t *testing.T) {
	var hits int
	var sig, timestamp, tenant string
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		body, _ = io.ReadAll(r.Body)
		sig = r.Header.Get("X-IAM-Signature")
		timestamp = r.Header.Get("X-IAM-Timestamp")
		tenant = r.Header.Get("X-IAM-Tenant")
	}))
	defer srv.Close()

	store := &fakeWebhookStore{subs: []consumer.WebhookSubscription{
		{ID: "wh_1", TenantID: "t_1", URL: srv.URL, Secret: "from-db-secret", Events: []string{"*"}},
	}}
	d := &consumer.Dispatcher{Deliveries: newTestDeliverySink(), Webhooks: store, Deliverer: consumer.NewDeliverer(srv.Client(), 1, 0)}
	delivery := deliveryledger.WebhookDelivery{
		WebhookID: "wh_1",
		Event:     mq.Event{ID: "whtest_1", Type: "webhook.deliver", TenantID: "t_1"},
	}
	envelope := mq.Event{Type: mq.EventWebhook, TenantID: "t_1", Payload: payload(t, delivery)}
	if err := d.Handle(context.Background(), envelope); err != nil {
		t.Fatal(err)
	}
	if hits != 1 {
		t.Fatalf("hits = %d", hits)
	}
	if len(store.lookups) != 1 || store.lookups[0] != "t_1/wh_1" {
		t.Fatalf("subscription lookups = %v", store.lookups)
	}
	if tenant != "t_1" {
		t.Fatalf("X-IAM-Tenant = %q", tenant)
	}
	// 签名用的是数据库里的密钥，而不是载荷里的任何东西。
	if want := "sha256=" + consumer.SignWebhook("from-db-secret", timestamp, body); sig != want {
		t.Fatalf("signature = %s, want %s", sig, want)
	}
	if strings.Contains(string(body), "from-db-secret") {
		t.Fatalf("delivered body leaked the signing secret: %s", body)
	}
}

// TestDispatchWebhookIgnoresInlineSubscription 证明消费端不再接受载荷自带的
// 订阅配置：即使有人往 MQ 里塞了明文密钥，也不会被用来签名。
func TestDispatchWebhookIgnoresInlineSubscription(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))
	defer srv.Close()

	store := &fakeWebhookStore{}
	d := &consumer.Dispatcher{Deliveries: newTestDeliverySink(), Webhooks: store, Deliverer: consumer.NewDeliverer(srv.Client(), 1, 0)}
	inline := json.RawMessage(`{"webhook":{"id":"wh_1","tenant_id":"t_1","url":"` + srv.URL + `","secret":"attacker-secret","events":["*"]},"event":{"type":"webhook.deliver","tenant_id":"t_1"}}`)
	err := d.Handle(context.Background(), mq.Event{Type: mq.EventWebhook, TenantID: "t_1", Payload: inline})
	if err == nil {
		t.Fatal("payload without webhook_id must fail closed")
	}
	if hits != 0 {
		t.Fatalf("inline subscription must never be delivered to, hits=%d", hits)
	}
}

// TestDispatchWebhookGoneSubscriptionIsAcknowledged 覆盖订阅在入队后被删除/停用：
// 没有目标可投递，事件应 ack 而不是无限重试。
func TestDispatchWebhookGoneSubscriptionIsAcknowledged(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))
	defer srv.Close()

	store := &fakeWebhookStore{subs: []consumer.WebhookSubscription{
		{ID: "wh_1", TenantID: "t_1", URL: srv.URL, Secret: "s", Events: []string{"*"}},
	}}
	d := &consumer.Dispatcher{Deliveries: newTestDeliverySink(), Webhooks: store, Deliverer: consumer.NewDeliverer(srv.Client(), 1, 0)}
	delivery := deliveryledger.WebhookDelivery{
		WebhookID: "wh_missing",
		Event:     mq.Event{Type: "webhook.deliver", TenantID: "t_1"},
	}
	if err := d.Handle(context.Background(), mq.Event{Type: mq.EventWebhook, TenantID: "t_1", Payload: payload(t, delivery)}); err != nil {
		t.Fatalf("gone subscription should be acknowledged: %v", err)
	}
	if hits != 0 {
		t.Fatalf("hits = %d", hits)
	}
}

// TestDispatchWebhookRequiresTenantAndStore 保证解析失败是硬错误，
// 不会退化成「按空租户查库」或「跳过」。
func TestDispatchWebhookRequiresTenantAndStore(t *testing.T) {
	delivery := deliveryledger.WebhookDelivery{
		WebhookID: "wh_1", Event: mq.Event{Type: "webhook.deliver", TenantID: "t_1"},
	}
	withStore := &consumer.Dispatcher{Deliveries: newTestDeliverySink(),
		Webhooks: &fakeWebhookStore{}, Deliverer: consumer.NewDeliverer(&http.Client{}, 1, 0),
	}
	if err := withStore.Handle(context.Background(), mq.Event{Type: mq.EventWebhook, Payload: payload(t, delivery)}); err == nil {
		t.Fatal("missing tenant must fail")
	}
	withoutStore := &consumer.Dispatcher{Deliveries: newTestDeliverySink(), Deliverer: consumer.NewDeliverer(&http.Client{}, 1, 0)}
	if err := withoutStore.Handle(context.Background(), mq.Event{Type: mq.EventWebhook, TenantID: "t_1", Payload: payload(t, delivery)}); err == nil {
		t.Fatal("missing webhook store must fail")
	}
}

func TestDispatchRejectsBadPayloadAndUnknownType(t *testing.T) {
	d := &consumer.Dispatcher{Deliveries: newTestDeliverySink()}
	if err := d.Handle(context.Background(), mq.Event{Type: mq.EventAuditLogged, Payload: json.RawMessage(`{`)}); err == nil {
		t.Fatal("bad audit payload should fail")
	}
	if err := d.Handle(context.Background(), mq.Event{Type: "unknown"}); err == nil {
		t.Fatal("unknown event type should fail")
	}
	if err := d.Handle(context.Background(), mq.Event{Type: mq.EventNotification, Payload: payload(t, notify.Notification{Channel: "sms", TenantID: "t_1", To: "x"})}); err == nil {
		t.Fatal("sms provider missing should fail")
	}
}

// 回归：多目标 Webhook 扇出中，若目标 A 到期并成功、目标 B 仍处于退避等待期（Pending > 0），
// Handle 必须返回错误避免 MQ 提前 ACK 永久丢失目标 B；当所有目标均已达终态（Pending == 0），
// 即使本轮有目标耗尽重试转为 abandoned，Handle 也必须返回 nil 干净 ACK。
func TestDispatchKeepsUnackedWhileSiblingPendingAndAcksWhenAllTerminal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	subA := consumer.WebhookSubscription{ID: "wh_a", URL: srv.URL + "/ok", Secret: "s", Events: []string{"*"}}
	subB := consumer.WebhookSubscription{ID: "wh_b", URL: srv.URL + "/fail", Secret: "s", Events: []string{"*"}}
	targetA := deliveryledger.NewDeliveryTarget("webhook", subA.ID+"|"+subA.URL)
	targetB := deliveryledger.NewDeliveryTarget("webhook", subB.ID+"|"+subB.URL)

	// 场景 1：仅目标 A 到期并成功，但目标 B 仍有 pending=1 → 必须返回 error，不提前 ACK。
	sinkWaiting := &recordingDeliverySink{
		due:     []deliveryledger.DeliveryRecord{{ID: "dr_a", TargetKey: targetA.TargetKey, Target: subA.ID, Status: deliveryledger.DeliveryPending}},
		pending: 1,
	}
	dWaiting := &consumer.Dispatcher{
		Audit:      &fakeAuditSink{},
		Webhooks:   &fakeWebhookStore{subs: []consumer.WebhookSubscription{subA, subB}},
		Deliverer:  consumer.NewDeliverer(srv.Client(), 1, 0),
		Deliveries: sinkWaiting,
	}
	ev := mq.Event{
		ID: "evt_multi", Type: mq.EventAuditLogged, TenantID: "t_1",
		Payload: payload(t, notify.AuditEvent{ID: "aud_1", TenantID: "t_1", Action: "login", Outcome: "success"}),
	}
	if err := dWaiting.Handle(context.Background(), ev); err == nil {
		t.Fatal("expected error while sibling target is still pending retry, got nil (premature ACK)")
	}

	// 场景 2：目标 B 失败并在 Mark 内达到重试上限转为终态（Pending == 0）→ 返回 nil，不再多余重投。
	sinkTerminal := &recordingDeliverySink{
		due:     []deliveryledger.DeliveryRecord{{ID: "dr_b", TargetKey: targetB.TargetKey, Target: subB.ID, Status: deliveryledger.DeliveryFailed}},
		pending: 0,
	}
	dTerminal := &consumer.Dispatcher{
		Audit:      &fakeAuditSink{},
		Webhooks:   &fakeWebhookStore{subs: []consumer.WebhookSubscription{subA, subB}},
		Deliverer:  consumer.NewDeliverer(srv.Client(), 1, 0),
		Deliveries: sinkTerminal,
	}
	if err := dTerminal.Handle(context.Background(), ev); err != nil {
		t.Fatalf("expected nil ACK when all targets reached terminal state, got %v", err)
	}
}
