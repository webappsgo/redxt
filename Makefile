# Project identity comes from IDEA.md, then the Git remote, then the directory path.
PROJECT_NAME := $(shell sed -n 's/^project_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_NAME),)
PROJECT_NAME := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)$$|\1|; s|\.git$$||' || basename "$$(pwd)")
endif
PROJECT_ORG := $(shell sed -n 's/^project_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_ORG),)
PROJECT_ORG := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)/[^/]+(\.git)?$$|\1|' || basename "$$(dirname "$$(pwd)")")
endif
INTERNAL_NAME := $(shell sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(INTERNAL_NAME),)
INTERNAL_NAME := $(PROJECT_NAME)
endif

# Version precedence: VERSION env > non-empty release.txt > short commit ID > devel outside git.
VERSION ?= $(shell v=; [ -r release.txt ] && v=$$(tr -d '[:space:]' < release.txt); if [ -n "$$v" ]; then echo "$$v"; else git rev-parse --short=7 HEAD 2>/dev/null || echo devel; fi)

# BuildEpoch — Unix build timestamp (seconds, UTC); the single captured time
# source. Lets the updater detect a newer daily build; BUILD_DATE below is
# derived from it, not captured independently.
BUILD_EPOCH := $(shell date -u +%s)
# Build info — ISO 8601 / RFC 3339 UTC per version_conventions.md, derived from BUILD_EPOCH
# Format: "2025-12-04T13:05:13Z"
BUILD_DATE := $(shell date -u -d @$(BUILD_EPOCH) +"%Y-%m-%dT%H:%M:%SZ")
COMMIT_ID := $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo "N/A")
# COMMIT_ID used directly - no VCS_REF alias

# Official site URL (OPTIONAL - never guess or assume)
# Sources (in order of precedence):
#   1. File: site.txt in project root (single line, URL only)
#   2. Environment variable: OFFICIAL_SITE=https://example.com
#   3. Empty (self-hosted projects - users must use --server flag)
# NEVER infer from project name, domain, or any other source
OFFICIAL_SITE := $(shell [ -f site.txt ] && cat site.txt || echo "$${OFFICIAL_SITE:-}")

# Linker flags to embed build info
# BuildDate is NOT embedded here - it is derived from BuildEpoch in the app's init()
LDFLAGS := -s -w \
	-X 'main.Version=$(VERSION)' \
	-X 'main.CommitID=$(COMMIT_ID)' \
	-X 'main.BuildEpoch=$(BUILD_EPOCH)' \
	-X 'main.OfficialSite=$(OFFICIAL_SITE)'

DEBUG_LDFLAGS := \
	-X 'main.Version=$(VERSION)' \
	-X 'main.CommitID=$(COMMIT_ID)' \
	-X 'main.BuildEpoch=$(BUILD_EPOCH)' \
	-X 'main.OfficialSite=$(OFFICIAL_SITE)'
DEBUG_GCFLAGS := all=-N -l

# Temporary build output and caches stay outside the checkout.
TMP_ROOT ?= $(if $(TMPDIR),$(TMPDIR),$(HOME)/.local/tmp)
PROJECT_TMP_DIR ?= $(TMP_ROOT)/$(PROJECT_ORG)/$(INTERNAL_NAME)
BINDIR = $(PROJECT_TMP_DIR)/go/bin
RELDIR = $(PROJECT_TMP_DIR)/go/release

# Go module and build caches are isolated to this project.
GO_CACHE ?= $(PROJECT_TMP_DIR)/go/mod
GO_BUILD ?= $(PROJECT_TMP_DIR)/go/build
GO_BUILD_MAX_MB ?= 20480
TRIM_GO_BUILD = { [ $$(du -sm $$GOCACHE | cut -f1) -lt $(GO_BUILD_MAX_MB) ] || go clean -cache; }

# Build targets (space-separated — consumed by shell for-loops; all 8 platforms)
PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64

# Resource limits — 8 GiB keeps the full gate within its test peak; govulncheck is bounded separately below.
DOCKER_MEM        ?= 8g
DOCKER_CPUS       ?= 2
DOCKER_CPU_SHARES ?= 256
DOCKER_TIMEOUT    ?= 3600
GO_TEST_TIMEOUT   ?= 45m

# Docker - Set REGISTRY based on your platform (ghcr.io, registry.gitlab.com, git.example.com)
REGISTRY ?= ghcr.io/$(PROJECT_ORG)/$(PROJECT_NAME)
# GO_DOCKER_RUN is the shared Docker command prefix so targets can add mounts.
GO_DOCKER_RUN := timeout -k 30 $(DOCKER_TIMEOUT) docker run --rm --no-healthcheck \
	--name $(PROJECT_NAME)-$$(od -An -N4 -tx1 /dev/urandom | tr -d '[:space:]') \
	--memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) \
	-v $(PWD):/app \
	-v $(PROJECT_TMP_DIR):$(PROJECT_TMP_DIR) \
	-v $(GO_CACHE):/usr/local/share/go/pkg/mod \
	-v $(GO_BUILD):/usr/local/share/go/cache \
	-w /app \
	-e PROJECT_TMP_DIR=$(PROJECT_TMP_DIR) \
	-e TMPDIR=$(PROJECT_TMP_DIR)/runs \
	-e CGO_ENABLED=0 \
	-e GOFLAGS=-buildvcs=false
GO_DOCKER := $(GO_DOCKER_RUN) casjaysdev/go:latest
# CGO_ENABLED=0 and GOFLAGS=-buildvcs=false are casjaysdev/go:latest defaults; set explicitly for clarity

.DEFAULT_GOAL := help
.PHONY: build test lint release docker clean help

# =============================================================================
# BUILD - Build all platforms + local binary (via Docker with cached modules)
# =============================================================================
build: clean
	@mkdir -p $(BINDIR) $(GO_CACHE) $(GO_BUILD) $(PROJECT_TMP_DIR)/runs
	@echo "Building version $(VERSION)..."

	# Tidy, download, local build and every platform in one toolchain container.
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(DEBUG_LDFLAGS)" -e BUILD_GCFLAGS="$(DEBUG_GCFLAGS)" casjaysdev/go:latest sh -c ' \
		set -e; \
		$(TRIM_GO_BUILD); \
		go mod tidy; \
		go mod download; \
		echo "Building $(PROJECT_NAME) (local platform)..."; \
		GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME) ./src; \
		if [ -d src/client ]; then \
			echo "Building $(PROJECT_NAME)-cli (local platform)..."; \
			GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-cli ./src/client; \
		fi; \
		if [ -d src/agent ]; then \
			echo "Building $(PROJECT_NAME)-agent (local platform)..."; \
			GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-agent ./src/agent; \
		fi; \
		for platform in $(PLATFORMS); do \
			OS=$${platform%/*}; \
			ARCH=$${platform#*/}; \
			EXT=""; \
			if [ "$$OS" = "windows" ]; then EXT=".exe"; fi; \
			echo "Building server $$OS/$$ARCH..."; \
			GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT ./src; \
			if [ -d src/client ]; then \
				echo "Building CLI $$OS/$$ARCH..."; \
				GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT ./src/client; \
			fi; \
			if [ -d src/agent ]; then \
				echo "Building agent $$OS/$$ARCH..."; \
				GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-agent-$$OS-$$ARCH$$EXT ./src/agent; \
			fi; \
		done'

	@echo "Build complete: $(BINDIR)/"

# =============================================================================
# RELEASE - Production binaries for all platforms, source archive and checksums
# =============================================================================
release:
	@mkdir -p $(RELDIR) $(GO_CACHE) $(GO_BUILD) $(PROJECT_TMP_DIR)/runs
	@rm -f $(RELDIR)/$(PROJECT_NAME)-* $(RELDIR)/version.txt $(RELDIR)/sha256.txt $(RELDIR)/sha512.txt
	@echo "Building production binaries, version $(VERSION)..."
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(LDFLAGS)" casjaysdev/go:latest sh -c ' \
		set -e; \
		$(TRIM_GO_BUILD); \
		go mod tidy; \
		go mod download; \
		for platform in $(PLATFORMS); do \
			OS=$${platform%/*}; ARCH=$${platform#*/}; EXT=""; \
			if [ "$$OS" = "windows" ]; then EXT=".exe"; fi; \
			echo "Building server $$OS/$$ARCH..."; \
			GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT ./src; \
			if [ -d src/client ]; then \
				echo "Building CLI $$OS/$$ARCH..."; \
				GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT ./src/client; \
			fi; \
			if [ -d src/agent ]; then \
				echo "Building agent $$OS/$$ARCH..."; \
				GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-agent-$$OS-$$ARCH$$EXT ./src/agent; \
			fi; \
		done'
	@echo "$(VERSION)" > $(RELDIR)/version.txt

	# Create source archive (exclude VCS and build artifacts)
	@tar --exclude='.git' --exclude='.github' --exclude='.gitea' \
		--exclude='binaries' --exclude='releases' --exclude='*.tar.gz' \
		-czf $(RELDIR)/$(PROJECT_NAME)-$(VERSION)-source.tar.gz .

	# Checksums
	@cd $(RELDIR) && sha256sum $(PROJECT_NAME)-* version.txt > sha256.txt && sha512sum $(PROJECT_NAME)-* version.txt > sha512.txt
	@echo "Release build complete: $(RELDIR)/"

# =============================================================================
# DOCKER - Build and push container to registry (set REGISTRY env var)
# =============================================================================
# Uses multi-stage Dockerfile - Go compilation happens inside Docker
# No pre-built binaries needed
docker:
	@echo "Building Docker image $(VERSION)..."

	# Ensure buildx is available
	@docker buildx version > /dev/null 2>&1 || (echo "docker buildx required" && exit 1)

	# Create/use the shared builder
	@docker buildx create --name multiarch-builder --use 2>/dev/null || \
		docker buildx use multiarch-builder

	# Build and load the host-platform image locally; CI/CD handles multi-arch publishing.
	@docker buildx build \
		-f docker/Dockerfile \
		--load \
		--build-arg VERSION="$(VERSION)" \
		--build-arg BUILD_DATE="$(BUILD_DATE)" \
		--build-arg BUILD_EPOCH="$(BUILD_EPOCH)" \
		--build-arg COMMIT_ID="$(COMMIT_ID)" \
		--build-arg OFFICIAL_SITE="$(OFFICIAL_SITE)" \
		-t $(REGISTRY):$(VERSION) \
		-t $(REGISTRY):latest \
		.

	@echo "Docker build complete: $(REGISTRY):$(VERSION)"

# =============================================================================
# TEST - Run all tests with coverage enforcement (via Docker)
# =============================================================================
test:
	@echo "Running tests with coverage..."
	@mkdir -p $(PROJECT_TMP_DIR)/runs $(GO_CACHE) $(GO_BUILD)
	@$(GO_DOCKER) sh -c ' \
		set -e; \
		mkdir -p "$$PROJECT_TMP_DIR/runs"; \
		COVDIR=$$(mktemp -d "$$PROJECT_TMP_DIR/runs/$(INTERNAL_NAME)-XXXXXX"); \
		trap '\''rm -r -- "$$COVDIR"'\'' EXIT; \
		$(TRIM_GO_BUILD); \
		go mod download; \
		go vet ./...; \
		staticcheck ./...; \
		GOMEMLIMIT=4GiB govulncheck ./...; \
		if ls tests/*.sh >/dev/null 2>&1; then shellcheck tests/*.sh; shfmt -d -i 2 -ci tests/*.sh; fi; \
		mkdir -p "$$COVDIR/data"; \
		TMPDIR="$$COVDIR" go test -timeout $(GO_TEST_TIMEOUT) -v -cover ./... -args -test.gocoverdir="$$COVDIR/data"; \
		go tool covdata textfmt -i="$$COVDIR/data" -o="$$COVDIR/coverage.out"; \
		COVERAGE=$$(go tool cover -func="$$COVDIR/coverage.out" | grep "^total:" | awk '\''{print $$3}'\'' | sed "s/%//"); \
		echo "Coverage: $$COVERAGE%"; \
		if [ $$(echo "$$COVERAGE < 60" | bc -l) -eq 1 ]; then echo "ERROR: Coverage is $$COVERAGE%, must be >= 60%" >&2; exit 1; fi; \
		echo "Tests complete - Coverage: $$COVERAGE% (>= 60% required) ✓"'
	@echo "Running the binary checks (start, --help, --version, CLI)..."
	@PROJECT_TMP_DIR="$(PROJECT_TMP_DIR)" BINDIR="$(BINDIR)" GO_CACHE="$(GO_CACHE)" GO_BUILD="$(GO_BUILD)" DOCKER_TIMEOUT="$(DOCKER_TIMEOUT)" "$(PWD)/tests/run_tests.sh"

lint:
	@mkdir -p $(GO_CACHE) $(GO_BUILD) $(PROJECT_TMP_DIR)/runs
	@$(GO_DOCKER) sh -c 'go mod download && go vet ./... && staticcheck ./... && if ls tests/*.sh >/dev/null 2>&1; then shellcheck tests/*.sh && shfmt -d -i 2 -ci tests/*.sh; fi'

# =============================================================================
# CLEAN - Remove build artifacts
# =============================================================================
clean:
	@rm -rf $(BINDIR) $(RELDIR)

# =============================================================================
# HELP - List the targets (the default goal)
# =============================================================================
help:
	@echo "Targets:"
	@echo "  build    Debug binaries for all platforms to $(BINDIR)/"
	@echo "  test     Lint, vulnerability scan, unit tests, then the binary checks (start, --help, --version, CLI)"
	@echo "  lint     Static analysis and format checks, no tests"
	@echo "  release  Production binaries for all platforms, source archive and checksums to $(RELDIR)/"
	@echo "  docker   Container image for the host platform (no push)"
	@echo "  clean    Remove $(BINDIR)/ and $(RELDIR)/"
	@echo "  help     This list"
