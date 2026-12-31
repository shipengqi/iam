// Command worker 消费 MQ 事件，处理审计落库、通知发送与 Webhook 投递。
// MQ_DRIVER 可选 memory（本地）/ rabbitmq / kafka。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/iam-platform/iam/apps/worker/internal/consumer"
	"github.com/iam-platform/iam/packages/go/platform/auditchain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/deliveryledger"
	"github.com/iam-platform/iam/packages/go/platform/domainverify"
	"github.com/iam-platform/iam/packages/go/platform/gdpr"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/outbox"
	"github.com/iam-platform/iam/packages/go/platform/sms"
)

var version = "dev"

func main() {
	if err := mainRun(); err != nil {
		os.Exit(1)
	}
}

// mainRun keeps deferred signal cleanup inside a function that returns before
// main decides the process exit code.
func mainRun() error {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, logger); err != nil {
		logger.Error("iam worker exited with error", "error", err)
		return err
	}
	return nil
}

// run loads configuration and runs the worker. Cleanup is owned by
// runWithConfig so no error path exits before deferred closes execute.
func run(ctx context.Context, logger *slog.Logger) error {
	cfg, err := LoadConfig()
	if err != nil {
		return fmt.Errorf("invalid worker configuration: %w", err)
	}
	return runWithConfig(ctx, cfg, logger)
}

func runWithConfig(ctx context.Context, cfg Config, logger *slog.Logger) error {
	gdb, err := db.Open(cfg.DBDriver, cfg.DBDSN)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		return fmt.Errorf("get sql db: %w", err)
	}
	// runWorkerLifecycle closes the database last once it takes ownership.
	// Setup failures before that must still release the pool.
	handedOff := false
	defer func() {
		if !handedOff {
			_ = sqlDB.Close()
		}
	}()
	store := db.New(gdb)

	var mailer mail.Mailer = mail.DiscardMailer{}
	if cfg.SMTPHost != "" {
		smtpMailer, err := mail.NewSMTPMailer(mail.Config{
			Host: cfg.SMTPHost, Port: cfg.SMTPPort, Username: cfg.SMTPUser,
			Password: cfg.SMTPPassword, From: cfg.SMTPFrom,
			FromName: cfg.SMTPFromName, UseTLS: cfg.SMTPUseTLS,
		})
		if err != nil {
			return fmt.Errorf("create smtp mailer: %w", err)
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
			return fmt.Errorf("create aliyun sms sender: %w", err)
		}
		smsSender = aliyunSender
	} else {
		logger.Warn("ALIYUN_SMS_ACCESS_KEY_ID not set, SMS uses DiscardSender")
	}

	var chain *auditchain.Chain
	if len(cfg.AuditCheckpointKey) > 0 {
		signer, err := auditchain.NewHMACCheckpointSigner(cfg.AuditCheckpointKey)
		if err != nil {
			return fmt.Errorf("create audit checkpoint signer: %w", err)
		}
		chain = auditchain.New(store, signer)
	} else {
		logger.Warn("AUDIT_CHECKPOINT_KEY not set; signed checkpoints are disabled")
	}

	// R-26：到期账号硬删是平台级定时任务，不占用 MQ 事件语义；Purger 通过
	// 显式 system reason 查询 deletion_requests，并按租户逐条清理。
	purger, err := gdpr.NewPurger(gdpr.NewGormStore(store), cfg.GDPRPurgeInterval, cfg.GDPRPurgeBatch)
	if err != nil {
		return fmt.Errorf("create GDPR purger: %w", err)
	}
	// ADR-0013：跨租户应用域名生命周期推进与周期复验由 worker 通过显式 db.System 执行。
	domainSweeper, err := domainverify.NewSweeper(
		domainverify.NewGormSweepStore(store), domainverify.NewHTTPFetcher(), time.Hour, 50,
	)
	if err != nil {
		return fmt.Errorf("create domain lifecycle sweeper: %w", err)
	}

	deliveries := deliveryledger.NewDeliveryStore(store)
	deliveries.MaxAttempts = cfg.WebhookAttempts
	// R22：运营状态保留清理由 worker 统一执行，按保留期分批删除已完成的
	// outbox/投递/收据/操作回执，未完成投递及其原始事件始终受保护。
	retentionSweeper, err := deliveryledger.NewRetentionSweeper(
		deliveryledger.NewGormRetentionStore(store), cfg.RetentionPeriod, cfg.RetentionBatch, cfg.RetentionInterval,
	)
	if err != nil {
		return fmt.Errorf("create retention sweeper: %w", err)
	}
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
		return fmt.Errorf("open queue (driver %s): %w", cfg.MQDriver, err)
	}

	// F1: committed outbox rows are delivered by this relay, not by business
	// services blocking on the broker. Leases make multiple workers safe.
	relay := outbox.NewRelay(store, queue, cfg.RelayOwner)
	relay.PollInterval = cfg.RelayPoll
	relay.Batch = cfg.RelayBatch
	relay.MaxAttempts = cfg.RelayMaxAttempts
	relay.Log = logger

	ready := &atomic.Bool{}
	healthLn, err := net.Listen("tcp", cfg.HealthAddr)
	if err != nil {
		return fmt.Errorf("listen health %s: %w", cfg.HealthAddr, err)
	}
	healthMux := http.NewServeMux()
	healthMux.HandleFunc("/healthz", httpmiddleware.HealthHandler())
	healthMux.HandleFunc("/readyz", httpmiddleware.ReadinessHandler(ready.Load))
	healthSrv := &http.Server{Handler: healthMux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := healthSrv.Serve(healthLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("health server failed", "error", err)
		}
	}()
	healthDone := make(chan struct{})
	defer close(healthDone)
	go func() {
		select {
		case <-ctx.Done():
			ready.Store(false)
		case <-healthDone:
		}
	}()
	defer func() {
		ready.Store(false)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = healthSrv.Shutdown(shutdownCtx)
	}()

	handedOff = true
	return runWorkerLifecycle(ctx, queue, sqlDB, logger, func(run *workerRun) error {
		run.Go("outbox relay", relay.Run)
		run.Go("delivery retry scanner", func(ctx context.Context) error {
			return deliveries.RunRetryScanner(ctx, dispatcher.Handle, 15*time.Second, logger)
		})
		run.Go("operational retention sweeper", func(ctx context.Context) error {
			return retentionSweeper.Run(ctx, func(report deliveryledger.RetentionReport, err error) {
				if err != nil {
					logger.Error("retention sweep failed", "error", err)
					return
				}
				if report.Total() > 0 {
					logger.Info("retention sweep completed",
						"delivery_records", report.DeliveryRecords,
						"outbox_events", report.OutboxEvents,
						"consumer_receipts", report.ConsumerReceipts,
						"operation_records", report.OperationRecords)
				}
			})
		})
		if exportFn := checkpointExporter(chain, cfg.AuditCheckpointFile, cfg.AuditCheckpointTimeout, logger); exportFn != nil {
			run.Go("audit checkpoint exporter", func(ctx context.Context) error {
				ticker := time.NewTicker(time.Hour)
				defer ticker.Stop()
				for {
					select {
					case <-ctx.Done():
						return nil
					case <-ticker.C:
						if err := exportFn(ctx); err != nil && !errors.Is(err, context.Canceled) {
							logger.Error("periodic audit checkpoint export failed", "error", err)
						}
					}
				}
			})
		}
		run.Go("gdpr purger", func(ctx context.Context) error {
			return purger.Run(ctx, func(count int, err error) {
				if err != nil {
					logger.Error("gdpr purge failed", "error", err)
					return
				}
				if count > 0 {
					logger.Info("gdpr purge completed", "users", count)
				}
			})
		})
		run.Go("domain lifecycle sweeper", func(ctx context.Context) error {
			return domainSweeper.Run(ctx, func(count int, err error) {
				if err != nil {
					logger.Error("domain lifecycle sweep failed", "error", err)
					return
				}
				if count > 0 {
					logger.Info("domain lifecycle sweep completed", "reverified", count)
				}
			})
		})
		for _, topic := range consumer.Topics {
			topic := topic
			if err := queue.Subscribe(run.Context(), topic, "iam-worker", func(ctx context.Context, event mq.Event) error {
				if err := dispatcher.Handle(ctx, event); err != nil {
					logger.Error("handle event failed", "topic", topic, "type", event.Type, "error", err)
					return err // RabbitMQ NACK / Kafka 不提交 offset，等待重投
				}
				return nil
			}); err != nil {
				return fmt.Errorf("subscribe topic %s: %w", topic, err)
			}
		}
		ready.Store(true)
		logger.Info("iam worker started", "version", version, "db_driver", cfg.DBDriver, "mq_driver", cfg.MQDriver, "topics", consumer.Topics, "health_addr", cfg.HealthAddr)
		return nil
	}, checkpointExporter(chain, cfg.AuditCheckpointFile, cfg.AuditCheckpointTimeout, logger))
}

// checkpointExporter exports signed audit checkpoints after the worker has
// drained. The signing key is never written to this file. Each tenant gets its
// own timeout budget inside ExportAllWithTimeout instead of sharing one batch
// deadline across all tenants.
func checkpointExporter(chain *auditchain.Chain, file string, perTenantTimeout time.Duration, logger *slog.Logger) func(context.Context) error {
	if chain == nil || file == "" {
		return nil
	}
	return func(ctx context.Context) error {
		checkpoints, err := chain.ExportAllWithTimeout(ctx, perTenantTimeout)
		if err != nil {
			return fmt.Errorf("export audit checkpoints: %w", err)
		}
		body, err := json.MarshalIndent(checkpoints, "", "  ")
		if err != nil {
			return fmt.Errorf("encode audit checkpoint: %w", err)
		}
		tmp := file + ".tmp"
		if err := os.WriteFile(tmp, append(body, '\n'), 0600); err != nil {
			return fmt.Errorf("write audit checkpoint: %w", err)
		}
		if err := os.Rename(tmp, file); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("rename audit checkpoint: %w", err)
		}
		logger.Info("audit checkpoints exported", "file", file, "tenants", len(checkpoints))
		return nil
	}
}
