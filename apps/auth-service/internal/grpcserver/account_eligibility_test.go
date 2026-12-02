package grpcserver

import (
	"context"
	"database/sql"
	"reflect"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

type stubEligibility struct {
	single map[string]bool
	batch  map[string]bool
}

func (s *stubEligibility) Eligible(_ context.Context, _, userID string) (bool, error) {
	return s.single[userID], nil
}

func (s *stubEligibility) EligibleBatch(_ context.Context, _ string, _ []string) (map[string]bool, error) {
	return s.batch, nil
}

// TestStateReaderUsesAccountEligibilityPort 守护 gRPC 读边界不再自己写
// status/deleted_at 条件：它只问窄端口，端口的答案原样成为决策。
func TestStateReaderUsesAccountEligibilityPort(t *testing.T) {
	port := &stubEligibility{
		single: map[string]bool{"u1": true, "u2": false},
		batch:  map[string]bool{"u1": true, "u2": false},
	}
	reader := NewGormStateReader(&db.Store{}) // store 非空；SQL 路径由下面的桩端口替代
	reader.SetAccountEligibility(port)
	ctx := context.Background()
	if ok, err := reader.UserActive(ctx, "t1", "u1"); err != nil || !ok {
		t.Fatalf("UserActive(u1) = %v %v", ok, err)
	}
	if ok, err := reader.UserActive(ctx, "t1", "u2"); err != nil || ok {
		t.Fatalf("UserActive(u2) = %v %v", ok, err)
	}
	got, err := reader.UsersActive(ctx, "t1", []string{"u1", "u2"})
	if err != nil || !reflect.DeepEqual(got, port.batch) {
		t.Fatalf("UsersActive = %v %v", got, err)
	}
}

// TestEligibilityRowMatchesDomainPredicate 是 SQL 投影边界的跨路径表测试：
// 投影行（status + deleted_at）必须与权威 User 判定完全一致。
func TestEligibilityRowMatchesDomainPredicate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  string
		deleted bool
		want    bool
	}{
		{name: "active", status: domain.AccountActive, want: true},
		{name: "soft deleted active", status: domain.AccountActive, deleted: true, want: false},
		{name: "suspended", status: domain.AccountSuspended, want: false},
		{name: "suspended and deleted", status: domain.AccountSuspended, deleted: true, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := eligibilityRow{ID: "u1", Status: tc.status}
			if tc.deleted {
				row.DeletedAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}
			}
			if got := row.eligible(); got != tc.want {
				t.Fatalf("eligibilityRow.eligible = %v, want %v", got, tc.want)
			}
			deletedAt := gorm.DeletedAt{}
			if tc.deleted {
				deletedAt = gorm.DeletedAt{Time: time.Now().UTC(), Valid: true}
			}
			u := domain.User{Status: tc.status, DeletedAt: deletedAt}
			if got := u.CanAuthenticate(); got != tc.want {
				t.Fatalf("CanAuthenticate = %v, want %v", got, tc.want)
			}
		})
	}
}
