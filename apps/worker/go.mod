module github.com/iam-platform/iam/apps/worker

go 1.27

require (
	github.com/iam-platform/iam/packages/go/domain v0.0.0
	github.com/iam-platform/iam/packages/go/notify v0.0.0
	github.com/iam-platform/iam/packages/go/platform v0.0.0
)

require (
	filippo.io/edwards25519 v1.1.0 // indirect
	github.com/go-sql-driver/mysql v1.8.1 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/pgx/v5 v5.10.0 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	github.com/jinzhu/inflection v1.0.0 // indirect
	github.com/jinzhu/now v1.1.5 // indirect
	github.com/klauspost/compress v1.15.9 // indirect
	github.com/pierrec/lz4/v4 v4.1.15 // indirect
	github.com/rabbitmq/amqp091-go v1.17.0 // indirect
	github.com/segmentio/kafka-go v0.4.51 // indirect
	github.com/wneessen/go-mail v0.8.2 // indirect
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	gorm.io/driver/mysql v1.6.0 // indirect
	gorm.io/driver/postgres v1.6.3 // indirect
	gorm.io/gorm v1.31.2 // indirect
)

replace (
	github.com/iam-platform/iam/packages/go/domain => ../../packages/go/domain
	github.com/iam-platform/iam/packages/go/notify => ../../packages/go/notify
	github.com/iam-platform/iam/packages/go/platform => ../../packages/go/platform
)
