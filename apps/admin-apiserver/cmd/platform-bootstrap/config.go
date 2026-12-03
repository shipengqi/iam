package main

import (
	"fmt"

	"github.com/iam-platform/iam/packages/go/platform/configenv"
)

// Config is the environment-backed part of the operator command. Operator
// flags stay in run; every process-level value crosses this one seam.
type Config struct {
	DBDriver string
	DBDSN    string
	Region   string
}

// LoadConfig keeps the operator command's explicit DB_DSN requirement while
// sharing driver defaults with the services.
func LoadConfig() (Config, error) {
	dsn, err := configenv.Required("DB_DSN")
	if err != nil {
		return Config{}, fmt.Errorf("bootstrap config: %w", err)
	}
	return Config{
		DBDriver: configenv.String("DB_DRIVER", configenv.DefaultDBDriver),
		DBDSN:    dsn,
		Region:   configenv.String("AUTH_REGION", ""),
	}, nil
}
