package consumer

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/retrypolicy"
	"github.com/iam-platform/iam/packages/go/platform/secret"
	"gorm.io/gorm"
)

// WebhookSubscription 订阅配置（来自 webhooks 表）。
type WebhookSubscription struct {
	ID       string   `json:"id"`
	TenantID string   `json:"tenant_id"`
	URL      string   `json:"url"`
	Secret   string   `json:"secret"`
	Events   []string `json:"events"`
}

// ErrWebhookSubscriptionGone 表示显式投递引用的订阅已被删除或停用。
// 这类事件没有可投递的目标，消费端 ack 而不重试。
var ErrWebhookSubscriptionGone = errors.New("consumer: webhook subscription is not active")

// WebhookStore 读取启用中的 Webhook 订阅。
type WebhookStore interface {
	ActiveSubscriptions(ctx context.Context, tenantID string) ([]WebhookSubscription, error)
	// Subscription 按租户 + ID 读取单个启用中的订阅，并在读取时解密签名密钥。
	// 显式投递只携带订阅 ID，密钥从不经过 outbox 或 MQ。
	Subscription(ctx context.Context, tenantID, id string) (WebhookSubscription, error)
}

// GormWebhookStore 从 webhooks 表读取订阅，强制租户作用域。
type GormWebhookStore struct{ store *db.Store }

func NewGormWebhookStore(store *db.Store) *GormWebhookStore {
	return &GormWebhookStore{store: store}
}

func (s *GormWebhookStore) ActiveSubscriptions(ctx context.Context, tenantID string) ([]WebhookSubscription, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("consumer: webhook tenant required")
	}
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), s.store)
	if err != nil {
		return nil, err
	}
	var rows []domain.Webhook
	if err := scoped.Where("status = ?", "active").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]WebhookSubscription, 0, len(rows))
	for _, row := range rows {
		// 解密失败（密钥轮换/损坏）不能让整批订阅失败，否则一个坏行会阻断该租户全部 Webhook。
		sub, err := subscriptionFromRow(row)
		if err != nil {
			continue
		}
		out = append(out, sub)
	}
	return out, nil
}

// Subscription 解析显式投递引用的单个订阅。删除或停用的订阅返回
// ErrWebhookSubscriptionGone，调用方据此 ack 而不是无限重试。
func (s *GormWebhookStore) Subscription(ctx context.Context, tenantID, id string) (WebhookSubscription, error) {
	if tenantID == "" || id == "" {
		return WebhookSubscription{}, fmt.Errorf("consumer: webhook tenant and id are required")
	}
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), s.store)
	if err != nil {
		return WebhookSubscription{}, err
	}
	var row domain.Webhook
	err = scoped.Where("id = ? AND status = ?", id, "active").First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return WebhookSubscription{}, ErrWebhookSubscriptionGone
	}
	if err != nil {
		return WebhookSubscription{}, err
	}
	return subscriptionFromRow(row)
}

// subscriptionFromRow 把一行加密配置转成可投递订阅。坏密钥是硬错误：
// 绝不能用空密钥或密文本身去签名。
func subscriptionFromRow(row domain.Webhook) (WebhookSubscription, error) {
	var events []string
	if err := json.Unmarshal([]byte(row.Events), &events); err != nil {
		return WebhookSubscription{}, fmt.Errorf("consumer: webhook %s events: %w", row.ID, err)
	}
	signingSecret, err := secret.Decrypt(row.Secret)
	if err != nil {
		return WebhookSubscription{}, fmt.Errorf("consumer: webhook %s secret: %w", row.ID, err)
	}
	return WebhookSubscription{
		ID: row.ID, TenantID: row.TenantID, URL: row.URL, Secret: signingSecret, Events: events,
	}, nil
}

var _ WebhookStore = (*GormWebhookStore)(nil)

// WebhookDelivery 显式投递载荷（mq.EventWebhook）。
// 只携带订阅引用与待投递事件：URL 与签名密钥由 worker 在投递时从
// webhooks 表读取，明文密钥不允许出现在 outbox_events 或 MQ 中。
type WebhookDelivery struct {
	WebhookID string   `json:"webhook_id"`
	Event     mq.Event `json:"event"`
}

// HTTPDoer 便于测试注入；*http.Client 天然满足。
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// Deliverer 以 HMAC-SHA256 签名投递 Webhook，失败按指数退避重试。
type Deliverer struct {
	client   HTTPDoer
	attempts int
	backoff  time.Duration
}

func NewDeliverer(client HTTPDoer, attempts int, backoff time.Duration) *Deliverer {
	// nil 不是「用默认客户端」而是「用投递专用客户端」：http.DefaultClient
	// 没有超时、跟随 10 次重定向、拨号期不校验目标地址，不能出现在生产路径上。
	if client == nil {
		client = NewWebhookClient()
	}
	if attempts <= 0 {
		attempts = 3
	}
	return &Deliverer{client: client, attempts: attempts, backoff: backoff}
}

// Deliver 投递单个事件；2xx 视为成功。
func (d *Deliverer) Deliver(ctx context.Context, sub WebhookSubscription, event mq.Event) error {
	if sub.URL == "" || !sub.Wants(event.Type) {
		return nil
	}
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < d.attempts; attempt++ {
		if attempt > 0 {
			delay := retrypolicy.Backoff(d.backoff, attempt, 0)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}
		lastErr = d.post(ctx, sub, event, body)
		if lastErr == nil {
			return nil
		}
	}
	return fmt.Errorf("consumer: webhook %s delivery failed: %w", sub.ID, lastErr)
}

// DeliverOnce performs one signed POST. The durable path uses it so the
// attempt budget lives in DeliveryStore instead of inside the transport.
func (d *Deliverer) DeliverOnce(ctx context.Context, sub WebhookSubscription, event mq.Event) error {
	if sub.URL == "" || !sub.Wants(event.Type) {
		return nil
	}
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}
	return d.post(ctx, sub, event, body)
}

func (d *Deliverer) post(ctx context.Context, sub WebhookSubscription, event mq.Event, body []byte) error {
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	signature := SignWebhook(sub.Secret, timestamp, body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-IAM-Event", event.Type)
	req.Header.Set("X-IAM-Tenant", sub.TenantID)
	// Receivers can dedupe at-least-once deliveries by this stable key.
	req.Header.Set("X-IAM-Delivery", sub.ID+":"+event.ID)
	req.Header.Set("X-IAM-Event-ID", event.ID)
	req.Header.Set("X-IAM-Timestamp", timestamp)
	req.Header.Set("X-IAM-Signature", "sha256="+signature)

	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// 只读到上限为止：接收方回吐大响应不能变成 worker 的内存与连接占用。
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, webhookMaxResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

// SignWebhook 计算签名：HMAC-SHA256(secret, timestamp + "." + body)。
func SignWebhook(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// Wants 判断订阅是否接收该事件类型。"*" 接收全部事件。
func (s WebhookSubscription) Wants(eventType string) bool {
	for _, want := range s.Events {
		if want == "*" || want == eventType {
			return true
		}
		// 支持 audit.* / user.* 前缀匹配。
		if strings.HasSuffix(want, ".*") && strings.HasPrefix(eventType, strings.TrimSuffix(want, "*")) {
			return true
		}
	}
	return false
}
