package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantresolver"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

// TestConfigEffectRead 是跨应用配置生效链路的「公开端点读」半场：
// 读取 admin-apiserver 真写入的共享 DB fixture，验证 auth-service 的公开投影、
// 草稿不可见、policy_version 对账与 fail-closed 语义。
func TestConfigEffectRead(t *testing.T) {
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

	var exists int64
	if err := gdb.Model(&domain.Tenant{}).Where("id = ?", tenantID).Count(&exists).Error; err != nil {
		t.Fatal(err)
	}
	if exists == 0 {
		t.Skip("admin write fixture missing; run scripts/e2e-config.sh or TestConfigEffectWrite first")
	}
	defer func() {
		_ = gdb.Exec("DELETE FROM tenant_brandings WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", tenantID).Error
	}()

	store := db.New(gdb)
	admission := tenantadmission.NewService(
		tenantadmission.NewGormTenantSource(store), "cn-east", 30*time.Second)
	brands := tenantbranding.NewGormReader(store)
	resolver := tenantresolver.New(tenantresolver.StaticStore{Entries: map[string]tenantresolver.TenantRef{}})
	router := handler.NewPublicRouter(admission, brandResolverFor(brands), resolver)

	get := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	configPath := "/api/v1/public/tenants/" + tenantID + "/config"
	brandPath := "/api/v1/public/tenants/" + tenantID + "/branding"

	// 1) 策略投影：管理端写入的 captcha_mode / allow_register / min_length 必须可见。
	w := get(configPath)
	if w.Code != http.StatusOK {
		t.Fatalf("public config: %d %s", w.Code, w.Body.String())
	}
	var cfgEnv struct {
		Data struct {
			Auth struct {
				CaptchaMode   string `json:"captcha_mode"`
				AllowRegister bool   `json:"allow_register"`
			} `json:"auth"`
			Password struct {
				MinLength int `json:"min_length"`
			} `json:"password"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &cfgEnv); err != nil {
		t.Fatal(err)
	}
	if cfgEnv.Data.Auth.CaptchaMode != "behavior" || cfgEnv.Data.Auth.AllowRegister ||
		cfgEnv.Data.Password.MinLength != 12 {
		t.Fatalf("public config projection = %+v", cfgEnv.Data)
	}

	// 1b) 新验证码字段不进公开 config（客户端从挑战得知），但必须由
	// captcha.Gate 从真库配置生效：行为类型 slide、TTL 120 秒。
	adm, err := admission.Admit(context.Background(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := captcha.NewGate(captcha.NewMemoryStore()).Issue(context.Background(), adm, captcha.KindBehavior)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Kind != captcha.KindBehavior || ch.Behavior != captcha.BehaviorSlide || ch.ExpiresIn != 120 {
		t.Fatalf("captcha challenge from stored config = %+v", ch)
	}

	// 2) 品牌投影：只包含已发布字段，草稿元数据不得泄漏。
	w = get(brandPath)
	if w.Code != http.StatusOK {
		t.Fatalf("public branding: %d %s", w.Code, w.Body.String())
	}
	var brandEnv struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &brandEnv); err != nil {
		t.Fatal(err)
	}
	if brandEnv.Data["productName"] != "E2E 品牌" {
		t.Fatalf("published productName = %v", brandEnv.Data["productName"])
	}
	for _, leaked := range []string{"draftVersion", "draftJson", "publishedAt"} {
		if _, ok := brandEnv.Data[leaked]; ok {
			t.Fatalf("draft metadata %q leaked into public branding", leaked)
		}
	}
	login, _ := brandEnv.Data["login"].(map[string]any)
	if register, ok := login["showRegister"].(bool); !ok || register {
		t.Fatalf("published showRegister = %v, want false", login["showRegister"])
	}

	// 3) policy_version 对账：缓存命中后直接改 DB（模拟后续管理端写入），
	// 下一次 Admit 必须立即看到新值，不能等 30s TTL。
	var tenant domain.Tenant
	if err := gdb.Where("id = ?", tenantID).First(&tenant).Error; err != nil {
		t.Fatal(err)
	}
	var authCfg domain.AuthPolicy
	if err := json.Unmarshal([]byte(tenant.AuthPolicy), &authCfg); err != nil {
		t.Fatal(err)
	}
	authCfg.AllowRegister = true
	raw, _ := json.Marshal(authCfg)
	if err := gdb.Model(&domain.Tenant{}).Where("id = ?", tenantID).Updates(map[string]any{
		"auth_policy": string(raw), "policy_version": tenant.PolicyVersion + 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	w = get(configPath)
	if w.Code != http.StatusOK {
		t.Fatalf("public config after version bump: %d %s", w.Code, w.Body.String())
	}
	var after struct{ Data struct{ Auth struct{ AllowRegister bool `json:"allow_register"` } `json:"auth"` } `json:"data"` }
	if err := json.Unmarshal(w.Body.Bytes(), &after); err != nil {
		t.Fatal(err)
	}
	if !after.Data.Auth.AllowRegister {
		t.Fatal("stale tenant config served after policy_version bump")
	}

	// 4) fail-closed：租户停用与跨区都必须拒绝，不能退回默认配置。
	// 生命周期变更必须同时推进 policy_version，否则新鲜缓存会对账命中旧状态；
	// 这与管理端写路径的语义一致（配置变更递增版本）。
	if err := gdb.Model(&domain.Tenant{}).Where("id = ?", tenantID).Updates(map[string]any{
		"status": "suspended", "policy_version": tenant.PolicyVersion + 2,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if w := get(configPath); w.Code == http.StatusOK || strings.Contains(w.Body.String(), "sso_enabled") {
		t.Fatalf("suspended tenant must fail closed: %d %s", w.Code, w.Body.String())
	}
	if err := gdb.Model(&domain.Tenant{}).Where("id = ?", tenantID).
		Update("status", "active").Error; err != nil {
		t.Fatal(err)
	}
	crossRegion := tenantadmission.NewService(
		tenantadmission.NewGormTenantSource(store), "cn-north", 30*time.Second)
	crossRouter := handler.NewPublicRouter(crossRegion, brandResolverFor(brands), resolver)
	w = httptest.NewRecorder()
	crossRouter.ServeHTTP(w, httptest.NewRequest(http.MethodGet, configPath, nil))
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-region public config = %d %s, want 403", w.Code, w.Body.String())
	}

	// 确认错误形状仍是统一响应包络，而不是默认配置。
	var envelope response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Error.Code == "" {
		t.Fatalf("missing error envelope: %s", w.Body.String())
	}
}
