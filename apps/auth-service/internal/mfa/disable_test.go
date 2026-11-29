package mfa_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
)

// SecretStore 必须含 Delete：解绑时清密钥的唯一入口。编译期断言防止接口再被悄悄收窄。
var _ mfa.SecretStore = mfa.NewMemorySecretStore()

var errStoreBoom = errors.New("mfa: store write failed")

// recordingFlagStore 记录 mfa_enabled 的写入，并可注入失败。
type recordingFlagStore struct {
	calls       []bool
	err         error
	lastTenant  string
	lastUser    string
	callCounter int
}

func (f *recordingFlagStore) SetMFAEnabled(ctx context.Context, tenantID, userID string, enabled bool) error {
	f.callCounter++
	if f.err != nil {
		return f.err
	}
	f.calls = append(f.calls, enabled)
	f.lastTenant, f.lastUser = tenantID, userID
	return nil
}

// stepRecorder 记录 delete / flag 的相对顺序，用于断言「不先关标志」。
type stepRecorder struct {
	steps []string
}

// instrumentedStore 复用内存实现，仅拦截 Delete 以注入失败与记录顺序。
type instrumentedStore struct {
	*mfa.RedisSecretStore
	rec       *stepRecorder
	deleteErr error
}

func (s *instrumentedStore) Delete(ctx context.Context, tenantID, userID string) error {
	s.rec.steps = append(s.rec.steps, "delete")
	if s.deleteErr != nil {
		return s.deleteErr
	}
	return s.RedisSecretStore.Delete(ctx, tenantID, userID)
}

type orderedFlagStore struct {
	*recordingFlagStore
	rec *stepRecorder
}

func (f *orderedFlagStore) SetMFAEnabled(ctx context.Context, tenantID, userID string, enabled bool) error {
	f.rec.steps = append(f.rec.steps, "flag")
	return f.recordingFlagStore.SetMFAEnabled(ctx, tenantID, userID, enabled)
}

// TestDisableDeletesSecretThenClearsFlag 是 C8 的主路径：解绑必须真的清掉旧 secret，
// 并把 mfa_enabled 置 false；顺序必须是先删 secret 后关标志。
func TestDisableDeletesSecretThenClearsFlag(t *testing.T) {
	ctx := context.Background()
	rec := &stepRecorder{}
	store := &instrumentedStore{RedisSecretStore: mfa.NewMemorySecretStore(), rec: rec}
	flags := &orderedFlagStore{recordingFlagStore: &recordingFlagStore{}, rec: rec}
	mgr := mfa.NewManager("IAM Test", store, mfa.WithMFAFlagStore(flags))

	enroll, err := mgr.Enroll(ctx, "t1", "u1", "alice")
	if err != nil {
		t.Fatal(err)
	}

	if err := mgr.Disable(ctx, "t1", "u1"); err != nil {
		t.Fatalf("Disable: %v", err)
	}

	// 旧 secret 必须不可再用：解绑后校验只能得到 ErrNotEnrolled。
	if err := mgr.Verify(ctx, "t1", "u1", "000000"); !errors.Is(err, mfa.ErrNotEnrolled) {
		t.Fatalf("after disable Verify err = %v, want ErrNotEnrolled", err)
	}
	if secret, err := store.Get(ctx, "t1", "u1"); err != nil || secret != "" {
		t.Fatalf("secret after disable = %q, err = %v; want empty", secret, err)
	}
	if len(flags.calls) != 1 || flags.calls[0] != false {
		t.Fatalf("flag writes = %v, want [false]", flags.calls)
	}
	if flags.lastTenant != "t1" || flags.lastUser != "u1" {
		t.Fatalf("flag scope = %s/%s", flags.lastTenant, flags.lastUser)
	}
	if len(rec.steps) != 2 || rec.steps[0] != "delete" || rec.steps[1] != "flag" {
		t.Fatalf("steps = %v, want [delete flag]（先关标志会留下旧密钥可用窗口）", rec.steps)
	}
	// 旧恢复码同样失效：代际随 secret 消失。
	if err := mgr.Verify(ctx, "t1", "u1", enroll.RecoveryCodes[0]); err == nil {
		t.Fatal("recovery code must not verify after disable")
	}
}

// TestDisableReturnsErrorAndKeepsFlagWhenDeleteFails 守「删除失败不得静默」：
// 删除失败时 Disable 必须返回错误，且绝不能顺手把标志关掉（那才是半状态）。
func TestDisableReturnsErrorAndKeepsFlagWhenDeleteFails(t *testing.T) {
	ctx := context.Background()
	rec := &stepRecorder{}
	store := &instrumentedStore{
		RedisSecretStore: mfa.NewMemorySecretStore(), rec: rec, deleteErr: errStoreBoom,
	}
	flags := &orderedFlagStore{recordingFlagStore: &recordingFlagStore{}, rec: rec}
	mgr := mfa.NewManager("IAM Test", store, mfa.WithMFAFlagStore(flags))

	if _, err := mgr.Enroll(ctx, "t1", "u1", "alice"); err != nil {
		t.Fatal(err)
	}
	err := mgr.Disable(ctx, "t1", "u1")
	if !errors.Is(err, errStoreBoom) {
		t.Fatalf("Disable err = %v, want %v（失败必须上抛，不能静默）", err, errStoreBoom)
	}
	if flags.callCounter != 0 {
		t.Fatalf("flag writes = %d, want 0（删除失败后不得改标志）", flags.callCounter)
	}
	if secret, err := store.Get(ctx, "t1", "u1"); err != nil || secret == "" {
		t.Fatalf("secret must survive failed delete, got %q err=%v", secret, err)
	}
}

// TestDisableRefusesWithoutFlagStore 覆盖「未注入标志写入端」：宁可拒绝，
// 也不删了 secret 却留下 mfa_enabled=true 的死锁。
func TestDisableRefusesWithoutFlagStore(t *testing.T) {
	ctx := context.Background()
	rec := &stepRecorder{}
	store := &instrumentedStore{RedisSecretStore: mfa.NewMemorySecretStore(), rec: rec}
	mgr := mfa.NewManager("IAM Test", store)

	if _, err := mgr.Enroll(ctx, "t1", "u1", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Disable(ctx, "t1", "u1"); err == nil {
		t.Fatal("Disable without flag store must fail")
	}
	if len(rec.steps) != 0 {
		t.Fatalf("steps = %v, want none（缺少标志端时不得先删 secret）", rec.steps)
	}
	if secret, err := store.Get(ctx, "t1", "u1"); err != nil || secret == "" {
		t.Fatalf("secret must be untouched, got %q err=%v", secret, err)
	}
}

// TestDisableReportsFlagWriteFailure 覆盖「secret 已删、标志写失败」：错误必须上抛，
// 调用方才能感知账户处于「要求 MFA 但未绑定」而不当成功处理。
func TestDisableReportsFlagWriteFailure(t *testing.T) {
	ctx := context.Background()
	rec := &stepRecorder{}
	store := &instrumentedStore{RedisSecretStore: mfa.NewMemorySecretStore(), rec: rec}
	flags := &orderedFlagStore{recordingFlagStore: &recordingFlagStore{err: errStoreBoom}, rec: rec}
	mgr := mfa.NewManager("IAM Test", store, mfa.WithMFAFlagStore(flags))

	if _, err := mgr.Enroll(ctx, "t1", "u1", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Disable(ctx, "t1", "u1"); !errors.Is(err, errStoreBoom) {
		t.Fatalf("Disable err = %v, want %v", err, errStoreBoom)
	}
}
