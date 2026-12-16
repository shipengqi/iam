// Command auth-service 是认证授权热路径服务。
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/iam-platform/iam/apps/auth-service/internal/authapp"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/redis/go-redis/v9"
)

var version = "dev"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)
	if err := run(logger); err != nil {
		logger.Error("auth-service exited with error", "error", err)
		os.Exit(1)
	}
}

// run owns every resource acquired during startup so all defers execute before
// main decides the process exit code.
func run(logger *slog.Logger) error {
	cfg, err := authapp.LoadConfig(version)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	gdb, err := db.Open(cfg.DBDriver, cfg.DBDSN)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		return fmt.Errorf("get sql db: %w", err)
	}
	defer sqlDB.Close()

	rdb := redis.NewClient(cfg.RedisOptions)
	defer rdb.Close()

	queue, err := mq.Open(cfg.MQDriver)
	if err != nil {
		return fmt.Errorf("open queue (driver %s): %w", cfg.MQDriver, err)
	}
	defer queue.Close()

	app, err := authapp.Build(context.Background(), cfg, authapp.Infra{
		Store: db.New(gdb), SQLDB: sqlDB, Redis: rdb, Queue: queue,
	})
	if err != nil {
		return fmt.Errorf("build auth-service: %w", err)
	}
	return app.Run()
}
