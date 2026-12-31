GO_PKGS = github.com/iam-platform/iam/apps/auth-service/... \
          github.com/iam-platform/iam/apps/admin-apiserver/... \
          github.com/iam-platform/iam/apps/worker/... \
          github.com/iam-platform/iam/packages/cli/... \
          github.com/iam-platform/iam/packages/go/domain/... \
          github.com/iam-platform/iam/packages/go/platform/... \
          github.com/iam-platform/iam/packages/go/rbac/... \
          github.com/iam-platform/iam/packages/go/notify/... \
          github.com/iam-platform/iam/packages/go/sdk/...

E2E_DB_DSN ?= postgres://iam:iam_dev@localhost:5432/iam?sslmode=disable
E2E_REDIS_ADDR ?= localhost:6379

.PHONY: dev build test test-migrate test-e2e test-e2e-config test-e2e-cross-app test-e2e-full tidy lint check-docs gen-contract gen-deploy-contract check-deploy-contract

# Regenerate the checked-in console-web client contract from the Go declaration.
gen-contract:
	go run ./packages/go/platform/admincontract/cmd/gen-ts

# Regenerate / verify the deployment env + OIDC registration adapters.
gen-deploy-contract:
	go run ./packages/cli/cmd/gendeploycontract

check-deploy-contract:
	go run ./packages/cli/cmd/gendeploycontract --check
	go test ./packages/go/platform/deploycontract/...
	go vet ./packages/go/platform/deploycontract/... ./packages/cli/cmd/gendeploycontract/...
	bash -n deploy/ecs/deploy.sh

dev:
	docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d

build:
	go build $(GO_PKGS)
	pnpm -r build

test:
	go test $(GO_PKGS)

# DSN-free parity contract for the shared migration module and its CLI adapter.
test-migrate:
	go test ./packages/go/platform/migrate ./packages/cli/cmd/migcontract
	go vet ./packages/go/platform/migrate ./packages/cli/cmd/migcontract
	bash -n deploy/docker/migrate.sh scripts/verify-b1-migrations.sh scripts/verify-b2-migrations.sh scripts/verify-b3-migrations.sh scripts/verify-c1-migrations.sh

test-e2e:
	cd apps/auth-service && E2E_DB_DSN='$(E2E_DB_DSN)' E2E_REDIS_ADDR='$(E2E_REDIS_ADDR)' \
		go test ./internal/webauthn ./internal/federation -run TestE2E -v
	cd apps/auth-service && B1_DB_DSN='$(E2E_DB_DSN)' B1_DB_DRIVER='postgres' \
		B1_REDIS_ADDR='$(E2E_REDIS_ADDR)' E2E_DB_DSN='$(E2E_DB_DSN)' E2E_REDIS_ADDR='$(E2E_REDIS_ADDR)' \
		go test ./internal/handler -run 'Test(E2E|B1|C1|C2|C3|D1|E2Production|F1Production|AuthorizeCheckWithRealKeyManagerAndCustomAudience)' -v
	cd apps/admin-apiserver && E2E_DB_DSN='$(E2E_DB_DSN)' \
		go test ./internal/scim -run TestE2E -v
	$(MAKE) test-e2e-config

# 跨应用配置生效 e2e：管理端真写 -> auth-service 公开端点读（真库，无浏览器）。
test-e2e-config:
	E2E_DB_DSN='$(E2E_DB_DSN)' bash scripts/e2e-config.sh

# 管理台 -> 托管页契约 e2e：两端共享假后端，无需 PG/Redis。
test-e2e-cross-app:
	pnpm --filter @iam/console-web test:e2e:cross-app

# 全栈手动 e2e：重建独立 iam_e2e 库 + 启停两个 Go 服务 + 真实 OIDC 浏览器闭环。
test-e2e-full:
	bash scripts/e2e-full.sh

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

# Verify docs links and reject stale references (archive, old paths, §15.x).
check-docs:
	node scripts/check-docs.mjs
