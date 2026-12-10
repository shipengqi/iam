package handler_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
	"github.com/iam-platform/iam/packages/go/platform/uow"
)

// TestConfigEffectWrite 是跨应用配置生效链路的「管理端写」半场：
// 用真实 GORM 仓储把策略与品牌写进共享 DB，供 auth-service 的公开端点读取。
// 与 scripts/e2e-config.sh 中的读半场测试共用同一个 E2E_CONFIG_TENANT。
func TestConfigEffectWrite(t *testing.T) {
	dsn := os.Getenv("E2E_DB_DSN")
	if dsn == "" {
		dsn = os.Getenv("TEST_PG_DSN")
	}
	if dsn == "" {
		t.Skip("E2E_DB_DSN not set")
	}
	driver := os.Getenv("TEST_DB_DRIVER")
	if driver == "" {
		driver = "postgres"
	}
	tenantID := os.Getenv("E2E_CONFIG_TENANT")
	if tenantID == "" {
		tenantID = "t-e2e-config-effect"
	}
	gdb, err := db.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()

	clean := func() {
		_ = gdb.Exec("DELETE FROM tenant_brandings WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", tenantID).Error
	}
	clean()
	// 编排脚本传 E2E_CONFIG_KEEP=1 时留下 fixture 给读半场测试；单跑本测试则自己清理。
	if os.Getenv("E2E_CONFIG_KEEP") != "1" {
		defer clean()
	}

	now := time.Now().UTC()
	authJSON, pwJSON, loginJSON, err := domain.DefaultTenantConfig().ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	tenant := &domain.Tenant{
		ID: tenantID, Code: "e2econfigeffect", Name: "Config Effect E2E",
		Status: "active", Region: "cn-east", StorageMode: "shared",
		AuthPolicy: authJSON, PasswordPolicy: pwJSON, LoginPolicy: loginJSON,
		PolicyVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
	if err := gdb.Create(tenant).Error; err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	store := db.New(gdb)
	deps := fullRouterDeps(nil, nil, nil, nil, nil)
	deps.TenantSvc = service.NewTenantService(repository.NewGormTenantRepository(store))
	deps.BrandingSvc = service.NewBrandingService(repository.NewGormBrandingRepository(store), uow.New(store))
	deps.AppBrandingSvc = service.NewAppBrandingService(repository.NewGormAppBrandingRepository(store), repository.NewGormAppBrandingRepository(store), tenantbranding.NewGormReader(store), uow.New(store))
	router := handler.NewRouter(deps)

	// 1) 策略写入：必须递增 policy_version，否则 auth-service 的版本对账无法感知变更。
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaBehaviorEnabled = true
	cfg.Auth.CaptchaBehaviorType = "slide"
	cfg.Auth.CaptchaImageDifficulty = "high"
	cfg.Auth.CaptchaTTLSeconds = 120
	cfg.Auth.AllowRegister = false
	cfg.Password.MinLength = 12
	body, _ := json.Marshal(cfg)
	w := doJSON(t, router, http.MethodPut, "/api/v1/tenants/me/config", string(body), tenantID)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT config: %d %s", w.Code, w.Body.String())
	}
	var stored domain.Tenant
	if err := gdb.Where("id = ?", tenantID).First(&stored).Error; err != nil {
		t.Fatal(err)
	}
	if stored.PolicyVersion <= tenant.PolicyVersion {
		t.Fatalf("policy_version = %d, want > %d", stored.PolicyVersion, tenant.PolicyVersion)
	}
	if stored.AuthPolicy == authJSON {
		t.Fatal("auth policy was not persisted")
	}
	// 新验证码字段必须随策略一起落库，供 auth-service 侧的 Gate 读取。
	var persisted domain.TenantConfig
	if err := json.Unmarshal([]byte(stored.AuthPolicy), &persisted.Auth); err != nil {
		t.Fatal(err)
	}
	if persisted.Auth.CaptchaBehaviorType != "slide" || persisted.Auth.CaptchaImageDifficulty != "high" ||
		persisted.Auth.CaptchaTTLSeconds != 120 {
		t.Fatalf("persisted captcha policy = %+v", persisted.Auth)
	}

	// 2) 品牌草稿：公开端点仍应看到旧值；publish 才推进已发布列。
	draft := []byte(`{"productName":"E2E 品牌","copyright":"© 2026 E2E","primaryColor":"#0071e3","login":{"showRegister":false}}`)
	w = doSimpleJSON(t, router, http.MethodPut, "/api/v1/tenants/me/branding", string(draft), tenantID)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT branding draft: %d %s", w.Code, w.Body.String())
	}
	var beforePublish struct {
		ConfigJSON  string
		PublishedAt *time.Time
	}
	if err := gdb.Table("tenant_brandings").Where("tenant_id = ?", tenantID).
		Select("config_json, published_at").Take(&beforePublish).Error; err != nil {
		t.Fatalf("read branding row: %v", err)
	}
	if beforePublish.PublishedAt != nil || bytes.Contains([]byte(beforePublish.ConfigJSON), []byte("E2E 品牌")) {
		t.Fatalf("draft leaked into published columns: %+v", beforePublish)
	}
	w = doSimpleJSON(t, router, http.MethodPost, "/api/v1/tenants/me/branding/publish", `{}`, tenantID)
	if w.Code != http.StatusOK {
		t.Fatalf("POST publish: %d %s", w.Code, w.Body.String())
	}
	var afterPublish struct {
		ConfigJSON  string
		PublishedAt *time.Time
	}
	if err := gdb.Table("tenant_brandings").Where("tenant_id = ?", tenantID).
		Select("config_json, published_at").Take(&afterPublish).Error; err != nil {
		t.Fatal(err)
	}
	if afterPublish.PublishedAt == nil || !bytes.Contains([]byte(afterPublish.ConfigJSON), []byte("E2E 品牌")) {
		t.Fatalf("publish did not advance published brand: %+v", afterPublish)
	}
	var postPublish domain.Tenant
	if err := gdb.Where("id = ?", tenantID).First(&postPublish).Error; err != nil {
		t.Fatal(err)
	}
	if postPublish.PolicyVersion != stored.PolicyVersion {
		t.Fatalf("branding publish must not bump policy_version: %d -> %d",
			stored.PolicyVersion, postPublish.PolicyVersion)
	}
}

// doSimpleJSON 与 doJSON 等价，但请求体可以为空对象以外的内容，专供品牌路由。
func doSimpleJSON(t *testing.T, h http.Handler, method, path, body, tenantID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	if tenantID != "" {
		req.Header.Set("X-Tenant-ID", tenantID)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}
