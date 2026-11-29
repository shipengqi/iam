package policychange_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/policychange"
	"github.com/iam-platform/iam/packages/go/platform/mq"
)

type stubBumper struct {
	versions map[string]int64
	err      error
	calls    int
}

func (s *stubBumper) BumpPolicyVersion(_ context.Context, tenantID string) (int64, error) {
	s.calls++
	if s.err != nil {
		return 0, s.err
	}
	if s.versions == nil {
		s.versions = map[string]int64{}
	}
	s.versions[tenantID]++
	return s.versions[tenantID], nil
}

type recordingPublisher struct {
	topic string
	event mq.Event
	err   error
	calls int
}

func (p *recordingPublisher) Publish(_ context.Context, topic string, event mq.Event) error {
	p.calls++
	p.topic, p.event = topic, event
	return p.err
}

// TestBumpPublishesRealVersion 证明广播的 version 来自原子递增结果，
// 不再是硬编码 1——这是版本对账生效的前提。
func TestBumpPublishesRealVersion(t *testing.T) {
	bumper := &stubBumper{}
	pub := &recordingPublisher{}
	svc := policychange.New(bumper, pub)

	for want := int64(1); want <= 3; want++ {
		v, err := svc.Bump(context.Background(), "t1", "u1")
		if err != nil || v != want {
			t.Fatalf("bump %d = %d / %v", want, v, err)
		}
		var payload mq.PolicyChangedPayload
		if err := json.Unmarshal(pub.event.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		if payload.TenantID != "t1" || payload.Version != want || !payload.Reload {
			t.Fatalf("payload = %+v, want version %d", payload, want)
		}
		if len(payload.Affected) != 1 || payload.Affected[0] != "u1" {
			t.Fatalf("affected = %v", payload.Affected)
		}
		if pub.topic != "policy" || pub.event.Type != mq.EventPolicyChanged {
			t.Fatalf("topic/type = %s/%s", pub.topic, pub.event.Type)
		}
	}
}

// TestBumpBumperErrorNoPublish 递增失败时不广播，避免发出与 DB 不一致的 version。
func TestBumpBumperErrorNoPublish(t *testing.T) {
	pub := &recordingPublisher{}
	svc := policychange.New(&stubBumper{err: errors.New("db down")}, pub)
	if _, err := svc.Bump(context.Background(), "t1"); err == nil {
		t.Fatal("bump error must propagate")
	}
	if pub.calls != 0 {
		t.Fatal("must not publish when version bump failed")
	}
}

// TestBumpPublishFailureDoesNotFailWrite 发布失败不回滚业务写（版本已递增），
// 各 auth 实例还有 TTL + 版本对账兜底。
func TestBumpPublishFailureDoesNotFailWrite(t *testing.T) {
	bumper := &stubBumper{}
	pub := &recordingPublisher{err: errors.New("mq down")}
	svc := policychange.New(bumper, pub)
	v, err := svc.Bump(context.Background(), "t1")
	if err != nil || v != 1 {
		t.Fatalf("bump = %d / %v, want 1 / nil", v, err)
	}
}
