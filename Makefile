GO_PKGS = github.com/iam-platform/iam/apps/auth-service/... \
          github.com/iam-platform/iam/apps/admin-apiserver/... \
          github.com/iam-platform/iam/apps/worker/... \
          github.com/iam-platform/iam/packages/cli/... \
          github.com/iam-platform/iam/packages/go/domain/... \
          github.com/iam-platform/iam/packages/go/platform/... \
          github.com/iam-platform/iam/packages/go/rbac/... \
          github.com/iam-platform/iam/packages/go/notify/... \
          github.com/iam-platform/iam/packages/go/sdk/...

E2E_DB_DSN ?= postgres://admin:Aa123456@localhost:5432/iam?sslmode=disable
E2E_REDIS_ADDR ?= localhost:6379

.PHONY: dev build test test-e2e tidy lint

dev:
	docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d

build:
	go build $(GO_PKGS)
	pnpm -r build

test:
	go test $(GO_PKGS)

test-e2e:
	cd apps/auth-service && E2E_DB_DSN='$(E2E_DB_DSN)' E2E_REDIS_ADDR='$(E2E_REDIS_ADDR)' \
		go test ./internal/webauthn ./internal/federation -run TestE2E -v
	cd apps/admin-apiserver && E2E_DB_DSN='$(E2E_DB_DSN)' \
		go test ./internal/scim -run TestE2E -v

# 前端托管页 UI e2e：复用本机 Chrome，mock 后端，无需 PG/Redis。
test-e2e-web:
	pnpm --filter @iam/pages-web build
	pnpm --filter @iam/pages-web test:e2e

tidy:
	go work sync
	pnpm install

lint:
	go vet $(GO_PKGS)
	pnpm -r typecheck
