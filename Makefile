.PHONY: lint lint-all lint-install setup-hooks test-unit test-privileged
GOLANGCI_LINT := $(shell pwd)/bin/golangci-lint
GOLANGCI_LINT_VERSION := v2.11.3
QEMU_ACCEL ?= auto

# Install golangci-lint locally if needed
$(GOLANGCI_LINT):
	@echo "Installing golangci-lint..."
	@mkdir -p ./bin
	@GOBIN=$(shell pwd)/bin go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

# Lint only changed files (fast, for pre-push)
lint: $(GOLANGCI_LINT)
	@echo "Running lint on changed files..."
	@$(GOLANGCI_LINT) run --new-from-rev=origin/main --timeout=2m

# Lint entire codebase (slow, matches CI)
lint-all: $(GOLANGCI_LINT)
	@echo "Running lint on all files..."
	@$(GOLANGCI_LINT) run --timeout=12m

# Just install the linter
lint-install: $(GOLANGCI_LINT)

# Setup git hooks for all developers
setup-hooks:
	@git config core.hooksPath .githooks
	@chmod +x .githooks/pre-push .githooks/commit-msg
	@echo "✅ Git hooks configured! Pre-push runs 'make lint'; commit-msg refuses attribution trailers"

# The selected topology and staged executables determine the guest test cases.
test-unit test-privileged:
	@test -n "$(QEMU_IMAGE)" && test -n "$(QEMU_IMAGE_SHA256)" && \
		test -n "$(QEMU_TOPOLOGY)" && test -n "$(QEMU_ARTIFACTS)" && \
		test -n "$(QEMU_OUTPUT)" || { echo "Set QEMU_IMAGE, QEMU_IMAGE_SHA256, QEMU_TOPOLOGY, QEMU_ARTIFACTS and QEMU_OUTPUT"; exit 2; }
	@python3 tests/integration/qemu/run.py \
		--image "$(QEMU_IMAGE)" --image-sha256 "$(QEMU_IMAGE_SHA256)" \
		--topology "$(QEMU_TOPOLOGY)" --artifacts "$(QEMU_ARTIFACTS)" \
		--output "$(QEMU_OUTPUT)" --accel "$(QEMU_ACCEL)"
