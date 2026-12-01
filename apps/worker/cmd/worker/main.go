// Command worker 消费 MQ 事件，处理审计落库、通知发送与 Webhook 投递。
// MQ_DRIVER 可选 memory（本地）/ rabbitmq / kafka。
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/iam-platform/iam/apps/worker/internal/consumer"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/outbox"
	"github.com/iam-platform/iam/packages/go/platform/sms"
)

var version = "dev"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	dbDriver := env("DB_DRIVER", "postgres")
	dbDSN := env("DB_DSN", "postgres://admin:Aa123456@localhost:5432/iam?sslmode=disable")
	gdb, err := db.Open(dbDriver, dbDSN)
	if err != nil {
		logger.Error("open database failed", "error", err)
		os.Exit(1)
	}
	sqlDB, _ := gdb.DB()
	defer sqlDB.Close()
	store := db.New(gdb)

	var mailer mail.Mailer = &mail.NoopMailer{}
	if host := os.Getenv("SMTP_HOST"); host != "" {
		port, _ := strconv.Atoi(env("SMTP_PORT", "587"))
		smtpMailer, err := mail.NewSMTPMailer(mail.Config{
			Host: host, Port: port, Username: os.Getenv("SMTP_USER"),
			Password: os.Getenv("SMTP_PASSWORD"), From: env("SMTP_FROM", "no-reply@iam.local"),
			FromName: "IAM", UseTLS: os.Getenv("SMTP_TLS") == "true",
		})
		if err != nil {
			logger.Error("create smtp mailer failed", "error", err)
			os.Exit(1)
		}
		mailer = smtpMailer
	}

	var smsSender sms.Sender = &sms.NoopSender{}
	if ak := os.Getenv("ALIYUN_SMS_ACCESS_KEY_ID"); ak != "" {
		aliyunSender, err := sms.NewAliyunSender(sms.AliyunConfig{
			AccessKeyID:         ak,
			AccessKeySecret:     os.Getenv("ALIYUN_SMS_ACCESS_KEY_SECRET"),
			RegionID:            env("ALIYUN_SMS_REGION_ID", "cn-hangzhou"),
			Endpoint:            os.Getenv("ALIYUN_SMS_ENDPOINT"),
			SignName:            os.Getenv("ALIYUN_SMS_SIGN_NAME"),
			DefaultTemplateCode: os.Getenv("ALIYUN_SMS_TEMPLATE_CODE"),
		})
		if err != nil {
			logger.Error("create aliyun sms sender failed", "error", err)
			os.Exit(1)
		}
		smsSender = aliyunSender
	} else {
		logger.Warn("ALIYUN_SMS_ACCESS_KEY_ID not set, SMS uses NoopSender")
	}

	attempts, _ := strconv.Atoi(env("WEBHOOK_ATTEMPTS", "3"))
	backoffMS, _ := strconv.Atoi(env("WEBHOOK_BACKOFF_MS", "200"))
	dispatcher := &consumer.Dispatcher{
		Audit:     consumer.NewGormAuditSink(store),
		Mailer:    mailer,
		SMS:       smsSender,
		Webhooks:  consumer.NewGormWebhookStore(store),
		Deliverer: consumer.NewDeliverer(nil, attempts, time.Duration(backoffMS)*time.Millisecond),
	}

	driver := env("MQ_DRIVER", "memory")
	queue, err := mq.Open(driver)
	if err != nil {
		logger.Error("open queue failed", "driver", driver, "error", err)
		os.Exit(1)
	}
	defer queue.Close()

	// F1: committed outbox rows are delivered by this relay, not by business
	// services blocking on the broker. Leases make multiple workers safe.
	relay := outbox.NewRelay(store, queue, env("WORKER_RELAY_OWNER", ""))
	if parsed, err := strconv.Atoi(env("RELAY_POLL_MS", "200")); err == nil && parsed > 0 {
		relay.PollInterval = time.Duration(parsed) * time.Millisecond
	}
	if parsed, err := strconv.Atoi(env("RELAY_BATCH", "32")); err == nil && parsed > 0 {
		relay.Batch = parsed
	}
	if parsed, err := strconv.Atoi(env("RELAY_MAX_ATTEMPTS", "5")); err == nil && parsed > 0 {
		relay.MaxAttempts = parsed
	}
	relay.Log = logger
	go func() {
		if err := relay.Run(ctx); err != nil {
			logger.Error("outbox relay stopped", "error", err)
		}
	}()

	for _, topic := range consumer.Topics {
		topic := topic
		if err := queue.Subscribe(ctx, topic, "iam-worker", func(ctx context.Context, event mq.Event) error {
			if err := dispatcher.Handle(ctx, event); err != nil {
				logger.Error("handle event failed", "topic", topic, "type", event.Type, "error", err)
				return err // RabbitMQ NACK / Kafka 不提交 offset，等待重投
			}
			return nil
		}); err != nil {
			logger.Error("subscribe failed", "topic", topic, "error", err)
			os.Exit(1)
		}
	}

	logger.Info("iam worker started", "version", version, "db_driver", dbDriver, "mq_driver", driver, "topics", consumer.Topics)
	<-ctx.Done()
	logger.Info("iam worker stopped")
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
