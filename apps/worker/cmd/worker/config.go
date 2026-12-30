package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/configenv"
	"github.com/iam-platform/iam/packages/go/platform/secret"
)

// Config is everything the worker process reads from its environment. main
// only opens infrastructure and runs it; parsing and validation live here.
type Config struct {
	DBDriver   string
	DBDSN      string
	MQDriver   string
	HealthAddr string

	SMTPHost     string
	SMTPPort     int
	SMTPUser     string
	SMTPPassword string
	SMTPFrom     string
	SMTPFromName string
	SMTPUseTLS   bool

	SMSAccessKeyID     string
	SMSAccessKeySecret string
	SMSRegionID        string
	SMSEndpoint        string
	SMSSignName        string
	SMSTemplateCode    string

	AuditCheckpointKey     []byte
	AuditCheckpointFile    string
	AuditCheckpointTimeout time.Duration

	WebhookAttempts int
	WebhookBackoff  time.Duration

	RelayOwner       string
	RelayPoll        time.Duration
	RelayBatch       int
	RelayMaxAttempts int

	GDPRPurgeInterval time.Duration
	GDPRPurgeBatch    int

	RetentionPeriod   time.Duration
	RetentionInterval time.Duration
	RetentionBatch    int
}

// LoadConfig reads and validates the worker contract before any infrastructure
// is opened. Malformed integers are startup errors, never silent defaults.
func LoadConfig() (Config, error) {
	var cfg Config
	var err error
	cfg.DBDriver = configenv.String("DB_DRIVER", configenv.DefaultDBDriver)
	cfg.DBDSN = configenv.String("DB_DSN", configenv.DefaultDBDSN)
	cfg.MQDriver = configenv.String("MQ_DRIVER", configenv.DefaultMQDriver)
	cfg.HealthAddr = configenv.String("WORKER_HEALTH_ADDR", ":8082")
	// Webhook 签名密钥在投递时经 secret 包解密；缺少密钥时不写明文，启动即失败。
	if err := secret.Configure(configenv.String("APP_ENV", "prod")); err != nil {
		return Config{}, fmt.Errorf("worker config: %w", err)
	}

	cfg.SMTPHost = os.Getenv("SMTP_HOST")
	cfg.SMTPPort, err = configenv.PositiveInt("SMTP_PORT", configenv.DefaultSMTPPort)
	if err != nil {
		return Config{}, fmt.Errorf("worker config: %w", err)
	}
	cfg.SMTPUser = os.Getenv("SMTP_USER")
	cfg.SMTPPassword = os.Getenv("SMTP_PASSWORD")
	cfg.SMTPFrom = configenv.String("SMTP_FROM", configenv.DefaultSMTPFrom)
	cfg.SMTPFromName = configenv.String("SMTP_FROM_NAME", "IAM")
	cfg.SMTPUseTLS, err = configenv.Bool("SMTP_TLS", false)
	if err != nil {
		return Config{}, fmt.Errorf("worker config: %w", err)
	}

	cfg.SMSAccessKeyID = os.Getenv("ALIYUN_SMS_ACCESS_KEY_ID")
	cfg.SMSAccessKeySecret = os.Getenv("ALIYUN_SMS_ACCESS_KEY_SECRET")
	cfg.SMSRegionID = configenv.String("ALIYUN_SMS_REGION_ID", "cn-hangzhou")
	cfg.SMSEndpoint = os.Getenv("ALIYUN_SMS_ENDPOINT")
	cfg.SMSSignName = os.Getenv("ALIYUN_SMS_SIGN_NAME")
	cfg.SMSTemplateCode = os.Getenv("ALIYUN_SMS_TEMPLATE_CODE")

	if raw := os.Getenv("AUDIT_CHECKPOINT_KEY"); raw != "" {
		cfg.AuditCheckpointKey, err = base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return Config{}, fmt.Errorf("worker config: AUDIT_CHECKPOINT_KEY must be base64: %w", err)
		}
	}
	cfg.AuditCheckpointFile = os.Getenv("AUDIT_CHECKPOINT_FILE")
	cfg.AuditCheckpointTimeout, err = configenv.Duration("AUDIT_CHECKPOINT_TIMEOUT_MS", 30*time.Second, time.Millisecond)
	if err != nil {
		return Config{}, fmt.Errorf("worker config: %w", err)
	}

	cfg.WebhookAttempts, err = configenv.PositiveInt("WEBHOOK_ATTEMPTS", 3)
	if err != nil {
		return Config{}, fmt.Errorf("worker config: %w", err)
	}
	cfg.WebhookBackoff, err = configenv.Duration("WEBHOOK_BACKOFF_MS", 200*time.Millisecond, time.Millisecond)
	if err != nil {
		return Config{}, fmt.Errorf("worker config: %w", err)
	}

	cfg.RelayOwner = os.Getenv("WORKER_RELAY_OWNER")
	cfg.RelayPoll, err = configenv.Duration("RELAY_POLL_MS", 200*time.Millisecond, time.Millisecond)
	if err != nil {
		return Config{}, fmt.Errorf("worker config: %w", err)
	}
	cfg.RelayBatch, err = configenv.PositiveInt("RELAY_BATCH", 32)
	if err != nil {
		return Config{}, fmt.Errorf("worker config: %w", err)
	}
	cfg.RelayMaxAttempts, err = configenv.PositiveInt("RELAY_MAX_ATTEMPTS", 5)
	if err != nil {
		return Config{}, fmt.Errorf("worker config: %w", err)
	}
	cfg.GDPRPurgeInterval, err = configenv.Duration("GDPR_PURGE_INTERVAL_MS", time.Hour, time.Millisecond)
	if err != nil {
		return Config{}, fmt.Errorf("worker config: %w", err)
	}
	cfg.GDPRPurgeBatch, err = configenv.PositiveInt("GDPR_PURGE_BATCH", 100)
	if err != nil {
		return Config{}, fmt.Errorf("worker config: %w", err)
	}
	cfg.RetentionPeriod, err = configenv.Duration("RETENTION_DAYS", 30*24*time.Hour, 24*time.Hour)
	if err != nil {
		return Config{}, fmt.Errorf("worker config: %w", err)
	}
	cfg.RetentionInterval, err = configenv.Duration("RETENTION_SWEEP_INTERVAL_MS", time.Hour, time.Millisecond)
	if err != nil {
		return Config{}, fmt.Errorf("worker config: %w", err)
	}
	cfg.RetentionBatch, err = configenv.PositiveInt("RETENTION_BATCH", 500)
	if err != nil {
		return Config{}, fmt.Errorf("worker config: %w", err)
	}
	return cfg, nil
}
