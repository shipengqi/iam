// Command auth-service 是认证授权热路径服务。
package main

import (
	"context"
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

	cfg, err := authapp.LoadConfig(version)
	if err != nil {
		logger.Error("load config failed", "error", err)
		os.Exit(1)
	}

	gdb, err := db.Open(cfg.DBDriver, cfg.DBDSN)
	if err != nil {
		logger.Error("open database failed", "error", err)
		os.Exit(1)
	}
	sqlDB, _ := gdb.DB()
	defer sqlDB.Close()

	rdb := redis.NewClient(cfg.RedisOptions)
	defer rdb.Close()

	queue, err := mq.Open(cfg.MQDriver)
	if err != nil {
		logger.Error("open queue failed", "driver", cfg.MQDriver, "error", err)
		os.Exit(1)
	}
	defer queue.Close()

	app, err := authapp.Build(context.Background(), cfg, authapp.Infra{
		Store: db.New(gdb), SQLDB: sqlDB, Redis: rdb, Queue: queue,
	})
	if err != nil {
		logger.Error("build auth-service failed", "error", err)
		os.Exit(1)
	}
	if err := app.Run(); err != nil {
		os.Exit(1)
	}
}
