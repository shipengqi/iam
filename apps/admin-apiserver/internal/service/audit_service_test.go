package service_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// TestAuditServiceVerifyFailClosed 锁定两件事：无租户上下文 400；
// 有租户但没配带外签名密钥时 503，绝不退化成「valid=true」。
func TestAuditServiceVerifyFailClosed(t *testing.T) {
	t.Setenv("AUDIT_CHECKPOINT_KEY", "")
	svc := service.NewAuditService(nil, nil)

	if _, err := svc.Verify(context.Background()); !isCode(err, response.CodeTenantMissing) {
		t.Fatalf("Verify without tenant: %v", err)
	}
	ctx := domain.WithTenant(context.Background(), "t_audit_svc")
	if _, err := svc.Verify(ctx); !isCode(err, response.CodeStateUnavailable) {
		t.Fatalf("Verify without signer: %v", err)
	}
	if _, err := svc.List(ctx, repository.AuditFilter{}); !isCode(err, response.CodeStateUnavailable) {
		t.Fatalf("List without repo: %v", err)
	}
	if _, err := svc.ExportCSV(ctx, repository.AuditFilter{}); !isCode(err, response.CodeStateUnavailable) {
		t.Fatalf("ExportCSV without repo: %v", err)
	}
}

func isCode(err error, want string) bool {
	api, ok := err.(*response.APIError)
	return ok && api.Code == want
}
