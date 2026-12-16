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
	svc, err := service.NewAuditService(nil, nil, nil)
	if err != nil {
		t.Fatalf("NewAuditService without key: %v", err)
	}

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

// TestAuditServiceRejectsMalformedCheckpointKey 锁定构造期 fail-closed：
// 过短的密钥必须报错，不能静默退化成「未配置校验器」。
func TestAuditServiceRejectsMalformedCheckpointKey(t *testing.T) {
	if _, err := service.NewAuditService(nil, nil, []byte("short")); err == nil {
		t.Fatal("short checkpoint key must be rejected")
	}
	svc, err := service.NewAuditService(nil, nil, []byte("0123456789abcdef"))
	if err != nil {
		t.Fatalf("valid checkpoint key: %v", err)
	}
	// store 缺失时仍无可用校验器，verify 保持 503 而不是「valid=true」。
	ctx := domain.WithTenant(context.Background(), "t_audit_svc")
	if _, err := svc.Verify(ctx); !isCode(err, response.CodeStateUnavailable) {
		t.Fatalf("Verify without store: %v", err)
	}
}

func isCode(err error, want string) bool {
	api, ok := err.(*response.APIError)
	return ok && api.Code == want
}
