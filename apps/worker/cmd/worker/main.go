// Command worker 消费 MQ 事件，处理审计落库、通知发送与 Webhook 投递。
// MQ_DRIVER 可选 memory（本地）/ rabbitmq / kafka。
package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/iam-platform/iam/apps/worker/internal/consumer"
	"github.com/iam-platform/iam/packages/go/platform/auditchain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/gdpr"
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

	cfg, err := LoadConfig()
	if err != nil {
		logger.Error("invalid worker configuration", "error", err)
		os.Exit(1)
	}
	gdb, err := db.Open(cfg.DBDriver, cfg.DBDSN)
	if err != nil {
		logger.Error("open database failed", "error", err)
		os.Exit(1)
	}
	sqlDB, _ := gdb.DB()
	defer sqlDB.Close()
	store := db.New(gdb)

	var mailer mail.Mailer = mail.DiscardMailer{}
	if cfg.SMTPHost != "" {
		smtpMailer, err := mail.NewSMTPMailer(mail.Config{
			Host: cfg.SMTPHost, Port: cfg.SMTPPort, Username: cfg.SMTPUser,
			Password: cfg.SMTPPassword, From: cfg.SMTPFrom,
			FromName: "IAM", UseTLS: cfg.SMTPUseTLS,
		})
		if err != nil {
			logger.Error("create smtp mailer failed", "error", err)
			os.Exit(1)
		}
		mailer = smtpMailer
	}

	var smsSender sms.Sender = sms.DiscardSender{}
	if cfg.SMSAccessKeyID != "" {
		aliyunSender, err := sms.NewAliyunSender(sms.AliyunConfig{
			AccessKeyID:         cfg.SMSAccessKeyID,
			AccessKeySecret:     cfg.SMSAccessKeySecret,
			RegionID:            cfg.SMSRegionID,
			Endpoint:            cfg.SMSEndpoint,
			SignName:            cfg.SMSSignName,
			DefaultTemplateCode: cfg.SMSTemplateCode,
		})
		if err != nil {
			logger.Error("create aliyun sms sender failed", "error", err)
			os.Exit(1)
		}
		smsSender = aliyunSender
	} else {
		logger.Warn("ALIYUN_SMS_ACCESS_KEY_ID not set, SMS uses DiscardSender")
	}

	var chain *auditchain.Chain
	if len(cfg.AuditCheckpointKey) > 0 {
		signer, err := auditchain.NewHMACCheckpointSigner(cfg.AuditCheckpointKey)
		if err != nil {
			logger.Error("create audit checkpoint signer failed", "error", err)
			os.Exit(1)
		}
		chain = auditchain.New(store, signer)
	} else {
		logger.Warn("AUDIT_CHECKPOINT_KEY not set; signed checkpoints are disabled")
	}

	deliveries := consumer.NewDeliveryStore(store)
	deliveries.MaxAttempts = cfg.WebhookAttempts
	dispatcher := &consumer.Dispatcher{
		Audit:      consumer.NewGormAuditSink(store),
		Mailer:     mailer,
		SMS:        smsSender,
		Webhooks:   consumer.NewGormWebhookStore(store),
		Deliverer:  consumer.NewDeliverer(consumer.NewWebhookClient(), cfg.WebhookAttempts, cfg.WebhookBackoff),
		Deliveries: deliveries,
	}

	queue, err := mq.Open(cfg.MQDriver)
	if err != nil {
		logger.Error("open queue failed", "driver", cfg.MQDriver, "error", err)
		os.Exit(1)
	}
	defer queue.Close()

	// F1: committed outbox rows are delivered by this relay, not by business
	// services blocking on the broker. Leases make multiple workers safe.
	relay := outbox.NewRelay(store, queue, cfg.RelayOwner)
	relay.PollInterval = cfg.RelayPoll
	relay.Batch = cfg.RelayBatch
	relay.MaxAttempts = cfg.RelayMaxAttempts
	relay.Log = logger
	go func() {
		if err := relay.Run(ctx); err != nil {
			logger.Error("outbox relay stopped", "error", err)
		}
	}()

	// R-26：到期账号硬删是平台级定时任务，不占用 MQ 事件语义；Purger 通过
	// 显式 system reason 查询 deletion_requests，并按租户逐条清理。
	purger, err := gdpr.NewPurger(gdpr.NewGormStore(store), cfg.GDPRPurgeInterval, cfg.GDPRPurgeBatch)
	if err != nil {
		logger.Error("create GDPR purger failed", "error", err)
		os.Exit(1)
	}
	go func() {
		if err := purger.Run(ctx, func(count int, err error) {
			if err != nil {
				logger.Error("gdpr purge failed", "error", err)
				return
			}
			if count > 0 {
				logger.Info("gdpr purge completed", "users", count)
			}
		}); err != nil {
			logger.Error("gdpr purger stopped", "error", err)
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

	logger.Info("iam worker started", "version", version, "db_driver", cfg.DBDriver, "mq_driver", cfg.MQDriver, "topics", consumer.Topics)
	<-ctx.Done()
	logger.Info("iam worker stopped")

	// Export checkpoints after shutdown so the verified tip exists outside the
	// audited database. The signing key is never written to this file.
	checkpointFile := cfg.AuditCheckpointFile
	if chain != nil && checkpointFile != "" {
		exportCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		checkpoints, err := chain.ExportAll(exportCtx)
		if err != nil {
			logger.Error("audit checkpoint export failed", "error", err)
			return
		}
		body, err := json.MarshalIndent(checkpoints, "", "  ")
		if err != nil {
			logger.Error("encode audit checkpoint failed", "error", err)
			return
		}
		if err := os.WriteFile(checkpointFile, append(body, '\n'), 0600); err != nil {
			logger.Error("write audit checkpoint failed", "error", err)
			return
		}
		logger.Info("audit checkpoints exported", "file", checkpointFile, "tenants", len(checkpoints))
	}
}
