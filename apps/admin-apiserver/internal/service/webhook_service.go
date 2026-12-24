package service

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/netguard"
	"github.com/iam-platform/iam/packages/go/platform/outbox"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/secret"
)

// WebhookInput 是创建/更新订阅的写模型。Secret 是明文，仅在服务边界加密一次。
type WebhookInput struct {
	URL    string   `json:"url"`
	Events []string `json:"events"`
	Secret string   `json:"secret"`
	Status string   `json:"status"`
}

// WebhookView 是读模型。Secret 永不返回明文，只返回是否已配置。
type WebhookView struct {
	ID        string   `json:"id"`
	URL       string   `json:"url"`
	Events    []string `json:"events"`
	Status    string   `json:"status"`
	HasSecret bool     `json:"has_secret"`
	CreatedAt string   `json:"created_at"`
}

// webhookStore 是 WebhookService 需要的最小仓储面。
// 真实实现是 GORM 仓储；测试用内存实现替换，无需数据库。
//
// Update 是订阅的唯一写入口：URL/事件/状态与轮换后的密钥必须由同一条语句
// 落地，拆成两次写会在第二次失败时留下「新配置 + 旧签名密钥」的组合
// （ADMIN-19）。hook.Secret 为空表示保持存储中的现有密钥。
type webhookStore interface {
	Create(ctx context.Context, hook *domain.Webhook) error
	Get(ctx context.Context, id string) (*domain.Webhook, error)
	List(ctx context.Context) ([]domain.Webhook, error)
	Update(ctx context.Context, hook *domain.Webhook) error
	Delete(ctx context.Context, id string) error
	DeliveryRecords(ctx context.Context, id string, limit int) ([]repository.DeliveryRecord, error)
}

// webhookPublisher 是 outbox 的最小发布面：只把事件持久化进 outbox，
// 不直接触达 broker，也不决定投递成功与否。
type webhookPublisher interface {
	Publish(ctx context.Context, topic string, event mq.Event) error
}

// WebhookService 拥有 webhook 的领域规则：SSRF 防护、事件白名单、密钥加密与测试投递。
type WebhookService struct {
	repo   webhookStore
	writer webhookPublisher
	// lookup 是写入期 DNS 解析 seam；生产使用系统解析器，测试注入确定性结果。
	lookup func(ctx context.Context, host string) ([]net.IPAddr, error)
}

// NewWebhookService 用真实仓储与 outbox writer 装配服务。
// 依赖缺失时保留 nil seam，由各方法按错误码 fail closed。
func NewWebhookService(repo *repository.GormWebhookRepository, store *db.Store) *WebhookService {
	svc := &WebhookService{}
	if repo != nil {
		svc.repo = repo
	}
	if store != nil {
		svc.writer = outbox.NewWriter(store)
	}
	return svc
}

func newWebhookService(repo webhookStore, publisher webhookPublisher) *WebhookService {
	return &WebhookService{repo: repo, writer: publisher}
}

// webhookTestDelivery 是 mq.EventWebhook 的投递载荷，与 worker 侧
// consumer.WebhookDelivery 同形。它只引用订阅 ID：签名密钥由 worker 在投递时
// 从 webhooks 表解密，明文密钥不允许写进 outbox_events 或 MQ。
type webhookTestDelivery struct {
	WebhookID string   `json:"webhook_id"`
	Event     mq.Event `json:"event"`
}

// allowedEventTypes 是订阅事件的白名单。未知事件不能订阅，避免拼出永远不触发的订阅。
var allowedEventTypes = map[string]bool{
	mq.EventPolicyChanged: true, mq.EventBrandingChanged: true, mq.EventJWKSRotated: true,
	mq.EventUserChanged: true, mq.EventDomainChanged: true, mq.EventAuditLogged: true,
	mq.EventNotification: true, mq.EventWebhook: true,
}

// validateWebhookURL 拒绝非 https、环回、私有/保留网段与无主机名地址（SSRF 防护）。
// 主机名会在写入期解析并校验全部地址，避免把明显指向内网的域名存进配置；
// 真正出网时 worker 的拨号期校验仍是权威边界（DNS rebinding）。
// 测试投递走同一校验，不能成为绕过入口。
func (s *WebhookService) validateWebhookURL(ctx context.Context, raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", response.NewAPIError(response.CodeValidation, "webhook url must be https with a host", nil)
	}
	if u.User != nil {
		return "", response.NewAPIError(response.CodeValidation, "webhook url must not contain credentials", nil)
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return "", response.NewAPIError(response.CodeValidation, "webhook url must be https with a host", nil)
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "", response.NewAPIError(response.CodeValidation, "webhook url targets a private network", nil)
	}
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if !netguard.IsPublicAddr(addr) {
			return "", response.NewAPIError(response.CodeValidation, "webhook url targets a private network", nil)
		}
		return u.String(), nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	lookup := net.DefaultResolver.LookupIPAddr
	if s != nil && s.lookup != nil {
		lookup = s.lookup
	}
	addresses, err := lookup(lookupCtx, host)
	if err != nil || len(addresses) == 0 {
		return "", response.NewAPIError(response.CodeValidation, "webhook url host cannot be resolved", nil)
	}
	for _, address := range addresses {
		if !netguard.IsPublicIP(address.IP) {
			return "", response.NewAPIError(response.CodeValidation, "webhook url targets a private network", nil)
		}
	}
	return u.String(), nil
}

func (s *WebhookService) validateEvents(events []string) ([]string, error) {
	if len(events) == 0 {
		return nil, response.NewAPIError(response.CodeValidation, "at least one event is required", nil)
	}
	out := make([]string, 0, len(events))
	seen := map[string]bool{}
	for _, e := range events {
		e = strings.TrimSpace(e)
		if e == "*" {
			if !seen[e] {
				out = append(out, e)
				seen[e] = true
			}
			continue
		}
		// 支持 audit.* / user.* / domain.* 这类前缀订阅，前缀必须匹配至少一个白名单事件。
		if strings.HasSuffix(e, ".*") {
			prefix := strings.TrimSuffix(e, "*")
			matched := false
			for allowed := range allowedEventTypes {
				if strings.HasPrefix(allowed, prefix) {
					matched = true
					break
				}
			}
			if !matched {
				return nil, response.NewAPIError(response.CodeValidation, "unsupported webhook event: "+e, nil)
			}
		} else if !allowedEventTypes[e] {
			return nil, response.NewAPIError(response.CodeValidation, "unsupported webhook event: "+e, nil)
		}
		if !seen[e] {
			out = append(out, e)
			seen[e] = true
		}
	}
	return out, nil
}

func (s *WebhookService) requireTenant(ctx context.Context) (string, error) {
	tid, err := db.ResolveTenant(ctx)
	if err != nil {
		return "", response.NewAPIError(response.CodeTenantMissing, "tenant context is required", nil)
	}
	return tid, nil
}

func (s *WebhookService) toView(hook *domain.Webhook) (WebhookView, error) {
	var events []string
	if err := json.Unmarshal([]byte(hook.Events), &events); err != nil {
		return WebhookView{}, response.NewAPIError(response.CodeInternal, "stored webhook events are invalid", nil)
	}
	return WebhookView{
		ID: hook.ID, URL: hook.URL, Events: events, Status: hook.Status,
		HasSecret: strings.TrimSpace(hook.Secret) != "", CreatedAt: hook.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
	}, nil
}

func (s *WebhookService) Create(ctx context.Context, in WebhookInput) (WebhookView, error) {
	tenantID, err := s.requireTenant(ctx)
	if err != nil {
		return WebhookView{}, err
	}
	// 输入校验先于依赖检查：请求非法时返回 400，与部署是否完整无关。
	u, err := s.validateWebhookURL(ctx, in.URL)
	if err != nil {
		return WebhookView{}, err
	}
	events, err := s.validateEvents(in.Events)
	if err != nil {
		return WebhookView{}, err
	}
	if strings.TrimSpace(in.Secret) == "" {
		return WebhookView{}, response.NewAPIError(response.CodeValidation, "webhook secret is required", nil)
	}
	if s == nil || s.repo == nil {
		return WebhookView{}, response.NewAPIError(response.CodeStateUnavailable, "webhook repository not configured", nil)
	}
	status := in.Status
	if status == "" {
		status = repository.WebhookStatusActive
	}
	if status != repository.WebhookStatusActive && status != repository.WebhookStatusInactive {
		return WebhookView{}, response.NewAPIError(response.CodeValidation, "invalid webhook status", nil)
	}
	eventsJSON, _ := json.Marshal(events)
	encrypted, err := secret.Encrypt(in.Secret)
	if err != nil {
		return WebhookView{}, response.NewAPIError(response.CodeStateUnavailable, "secret encryption is unavailable", nil)
	}
	hook := &domain.Webhook{
		ID: NewID("wh"), TenantID: tenantID, URL: u, Events: string(eventsJSON),
		Secret: encrypted, Status: status,
	}
	if err := s.repo.Create(ctx, hook); err != nil {
		return WebhookView{}, err
	}
	return s.toView(hook)
}

func (s *WebhookService) List(ctx context.Context) ([]WebhookView, error) {
	if _, err := s.requireTenant(ctx); err != nil {
		return nil, err
	}
	if s == nil || s.repo == nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "webhook repository not configured", nil)
	}
	rows, err := s.repo.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]WebhookView, 0, len(rows))
	for i := range rows {
		view, err := s.toView(&rows[i])
		if err != nil {
			return nil, err
		}
		out = append(out, view)
	}
	return out, nil
}

func (s *WebhookService) Update(ctx context.Context, id string, in WebhookInput) (WebhookView, error) {
	if _, err := s.requireTenant(ctx); err != nil {
		return WebhookView{}, err
	}
	if s == nil || s.repo == nil {
		return WebhookView{}, response.NewAPIError(response.CodeStateUnavailable, "webhook repository not configured", nil)
	}
	hook, err := s.repo.Get(ctx, id)
	if err != nil {
		return WebhookView{}, notFoundOrError(err)
	}
	// 局部更新：只提供 status 时保留原 URL/events（管理台启停开关）。
	u := hook.URL
	if strings.TrimSpace(in.URL) != "" {
		u, err = s.validateWebhookURL(ctx, in.URL)
		if err != nil {
			return WebhookView{}, err
		}
	}
	eventsJSON := hook.Events
	if len(in.Events) > 0 {
		events, err := s.validateEvents(in.Events)
		if err != nil {
			return WebhookView{}, err
		}
		encoded, _ := json.Marshal(events)
		eventsJSON = string(encoded)
	}
	status := in.Status
	if status == "" {
		status = hook.Status
	}
	if status != repository.WebhookStatusActive && status != repository.WebhookStatusInactive {
		return WebhookView{}, response.NewAPIError(response.CodeValidation, "invalid webhook status", nil)
	}
	hook.URL, hook.Events, hook.Status = u, eventsJSON, status
	// 新 secret 显式提供时才轮换；空字符串表示「保持原密钥」。
	// 加密放在写入之前，配置与密钥因此只有「都没写」和「一起写」两种结果。
	if strings.TrimSpace(in.Secret) != "" {
		encrypted, err := secret.Encrypt(in.Secret)
		if err != nil {
			return WebhookView{}, response.NewAPIError(response.CodeStateUnavailable, "secret encryption is unavailable", nil)
		}
		hook.Secret = encrypted
	}
	if err := s.repo.Update(ctx, hook); err != nil {
		return WebhookView{}, notFoundOrError(err)
	}
	return s.toView(hook)
}

func (s *WebhookService) Delete(ctx context.Context, id string) error {
	if _, err := s.requireTenant(ctx); err != nil {
		return err
	}
	if s == nil || s.repo == nil {
		return response.NewAPIError(response.CodeStateUnavailable, "webhook repository not configured", nil)
	}
	return notFoundOrError(s.repo.Delete(ctx, id))
}

// Test 发送一条受控测试事件。投递经 outbox 持久化，返回 envelope ID 供追踪，
// 不假装投递已成功——成功/失败由 worker 写入 delivery_records 后可见。
func (s *WebhookService) Test(ctx context.Context, id string) (string, error) {
	tenantID, err := s.requireTenant(ctx)
	if err != nil {
		return "", err
	}
	if s == nil || s.repo == nil || s.writer == nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "webhook delivery is not configured", nil)
	}
	hook, err := s.repo.Get(ctx, id)
	if err != nil {
		return "", notFoundOrError(err)
	}
	if hook.Status != repository.WebhookStatusActive {
		return "", response.NewAPIError(response.CodeConflict, "webhook is not active", nil)
	}
	// 测试事件类型固定为 webhook.deliver；只有订阅了它的 webhook 才会真正投递。
	events, err := decodeWebhookEvents(hook.Events)
	if err != nil {
		return "", response.NewAPIError(response.CodeInternal, "stored webhook events are invalid", nil)
	}
	if !wantsEvent(events, mq.EventWebhook) {
		return "", response.NewAPIError(response.CodeValidation, "subscription does not include webhook.deliver", nil)
	}
	// worker 的显式投递载荷是 {webhook_id, event}；测试也必须构造同一形状，
	// 否则消费端解出的订阅为空，测试事件会被静默丢弃。
	// 密钥不参与构造：worker 在投递时按 ID 读取并解密，明文密钥不出服务边界。
	eventID := NewID("whtest")
	testPayload, _ := json.Marshal(map[string]any{
		"webhook_id": id, "test": true, "message": "webhook delivery test",
	})
	event, err := mq.NewEvent(mq.EventSpec{
		ID: eventID, Type: mq.EventWebhook, TenantID: tenantID,
		Payload: testPayload, OccurredAt: time.Now().UTC(),
	})
	if err != nil {
		return "", err
	}
	delivery, err := json.Marshal(webhookTestDelivery{WebhookID: hook.ID, Event: event})
	if err != nil {
		return "", response.NewAPIError(response.CodeInternal, "webhook test payload is invalid", nil)
	}
	event.Payload = delivery
	if err := s.writer.Publish(ctx, "webhook", event); err != nil {
		return "", err
	}
	return eventID, nil
}

// DeliveryRecords 返回订阅的投递记录。
func (s *WebhookService) DeliveryRecords(ctx context.Context, id string, limit int) ([]repository.DeliveryRecord, error) {
	if _, err := s.requireTenant(ctx); err != nil {
		return nil, err
	}
	if s == nil || s.repo == nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "webhook repository not configured", nil)
	}
	if _, err := s.repo.Get(ctx, id); err != nil {
		return nil, notFoundOrError(err)
	}
	return s.repo.DeliveryRecords(ctx, id, limit)
}

func decodeWebhookEvents(eventsJSON string) ([]string, error) {
	var events []string
	if err := json.Unmarshal([]byte(eventsJSON), &events); err != nil {
		return nil, err
	}
	return events, nil
}

func wantsEvent(events []string, eventType string) bool {
	for _, e := range events {
		if e == "*" || e == eventType || (strings.HasSuffix(e, ".*") && strings.HasPrefix(eventType, strings.TrimSuffix(e, "*"))) {
			return true
		}
	}
	return false
}

func notFoundOrError(err error) error {
	if errors.Is(err, repository.ErrNotFound) {
		return response.NewAPIError(response.CodeNotFound, "webhook not found", nil)
	}
	if errors.Is(err, repository.ErrDuplicateCode) {
		return response.NewAPIError(response.CodeConflict, "webhook already exists", nil)
	}
	return err
}
