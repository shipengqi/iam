GO_PKGS = github.com/iam-platform/iam/apps/auth-service/... \
          github.com/iam-platform/iam/apps/admin-apiserver/... \
          github.com/iam-platform/iam/apps/worker/... \
          github.com/iam-platform/iam/packages/cli/... \
          github.com/iam-platform/iam/packages/go/domain/... \
          github.com/iam-platform/iam/packages/go/platform/... \
          github.com/iam-platform/iam/packages/go/rbac/... \
          github.com/iam-platform/iam/packages/go/notify/... \
          github.com/iam-platform/iam/packages/go/sdk/...

.PHONY: dev build test tidy lint

dev:
	docker compose up -d

build:
	go build $(GO_PKGS)
	pnpm -r build

test:
	go test $(GO_PKGS)

tidy:
	go work sync
	pnpm install

lint:
	go vet $(GO_PKGS)
	pnpm -r typecheck
