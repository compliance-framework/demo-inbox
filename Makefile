# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'.

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

##@ Help
help: ## Display this concise help, ie only the porcelain target
	@awk 'BEGIN {FS = ":.*##"; printf "\033[1mUsage\033[0m\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-30s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development
test: ## Run the tests (with the race detector)
	@go test -race ./...

lint: ## Run go vet and golangci-lint
	@go vet ./...
	@golangci-lint run ./...

clean: ## Cleanup build artifacts
	@rm -rf dist/

build: clean ## Build the binary into dist/demo-inbox
	@mkdir -p dist/
	@CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/demo-inbox .

.PHONY: help test lint clean build
