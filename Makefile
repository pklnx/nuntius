GO        ?= go
BIN       := bin/nuntius
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
# PostgreSQL with CREATEDB for `make test`: every database test creates and
# drops a database of its own (internal/store/storetest).
TEST_DATABASE_URL ?= postgres://nuntius:nuntius@localhost:5432/nuntius?sslmode=disable
# golangci-lint version for `make lint`; CI's lint job names the same version
# (.github/workflows/ci.yml). Dependabot cannot update `go install
# pkg@version`, so bump both here by hand.
GOLANGCI_LINT_VERSION := v2.14.0
GOLANGCI_LINT := bin/golangci-lint-$(GOLANGCI_LINT_VERSION)/golangci-lint
# govulncheck version for `make vuln`; bump it here by hand as well.
GOVULNCHECK_VERSION := v1.8.0
# sqlc version for `make sqlc`; bump it here by hand as well.
SQLC_VERSION := v1.31.1
# gitleaks version for secret scanning. Dependabot cannot update
# `go install pkg@version`, so bump it here by hand and rescan the full
# history (`make secrets`) after a bump.
GITLEAKS_VERSION := v8.30.1
GITLEAKS  := bin/gitleaks-$(GITLEAKS_VERSION)/gitleaks
# Git history to scan; `make secrets` scans all refs unless SECRETS_LOG_OPTS
# (git log options, e.g. a commit range) is set.
SECRETS_SOURCE ?= .
# actionlint version for the workflows check. Dependabot cannot update it
# either, so bump it here by hand.
ACTIONLINT_VERSION := v1.7.12
ACTIONLINT := bin/actionlint-$(ACTIONLINT_VERSION)/actionlint

.PHONY: build test test-unit lint vuln sqlc sqlc-check tidy secrets secrets-test links links-test workflows workflows-test \
	images image-test image-pins image-pins-test image-scripts-test

## build: the nuntius binary in bin/
build:
	$(GO) build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o $(BIN) ./cmd/nuntius

## test: all tests, including the PostgreSQL tests (TEST_DATABASE_URL)
test:
	TEST_DATABASE_URL="$(TEST_DATABASE_URL)" $(GO) test -race -shuffle=on -count=1 ./...

## test-unit: the tests that need no database (the database tests skip)
test-unit:
	TEST_DATABASE_URL= $(GO) test -race -shuffle=on ./...

# golangci-lint is built with the project's toolchain and verified through
# the Go checksum database, like gitleaks.
$(GOLANGCI_LINT):
	GOTOOLCHAIN=$$($(GO) env GOVERSION) GOBIN=$(CURDIR)/$(dir $(GOLANGCI_LINT)) $(GO) install \
		github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

## lint: golangci-lint with .golangci.yml (linters and gofmt/goimports)
lint: $(GOLANGCI_LINT)
	$(GOLANGCI_LINT) run

## vuln: govulncheck on all packages (queries vuln.go.dev)
# govulncheck must be built with the project's toolchain (see go.mod) to load
# packages that require it.
vuln:
	GOTOOLCHAIN=$$($(GO) env GOVERSION) $(GO) run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

## sqlc: generate internal/store/db from internal/store/queries and the migrations (sqlc.yaml)
# sqlc is built with the project's toolchain and verified through the Go
# checksum database, like govulncheck; CGO_ENABLED=0 selects its wasm
# parser.
sqlc:
	GOTOOLCHAIN=$$($(GO) env GOVERSION) CGO_ENABLED=0 $(GO) run github.com/sqlc-dev/sqlc/cmd/sqlc@$(SQLC_VERSION) generate

## sqlc-check: internal/store/db is what sqlc generates (fails on any difference)
sqlc-check:
	GOTOOLCHAIN=$$($(GO) env GOVERSION) CGO_ENABLED=0 $(GO) run github.com/sqlc-dev/sqlc/cmd/sqlc@$(SQLC_VERSION) diff

## tidy: go mod tidy
tidy:
	$(GO) mod tidy

# gitleaks is built with the project's toolchain and verified through the Go
# checksum database.
$(GITLEAKS):
	GOTOOLCHAIN=$$($(GO) env GOVERSION) GOBIN=$(CURDIR)/$(dir $(GITLEAKS)) $(GO) install \
		-ldflags=-X=github.com/zricethezav/gitleaks/v8/version.Version=$(GITLEAKS_VERSION) \
		github.com/zricethezav/gitleaks/v8@$(GITLEAKS_VERSION)

## secrets: scan the git history (all refs by default) for committed credentials
secrets: $(GITLEAKS)
	$(GITLEAKS) git --redact --verbose --no-banner --exit-code 1 --config .gitleaks.toml \
		--log-opts="$$SECRETS_LOG_OPTS" $(SECRETS_SOURCE)

## secrets-test: self-test of the secret scan (temporary git repos, no network)
secrets-test: $(GITLEAKS)
	GITLEAKS=$(CURDIR)/$(GITLEAKS) sh scripts/secret-scan-test.sh

## links: every relative Markdown link and heading anchor in the repository resolves
links:
	sh scripts/check-links.sh

## links-test: self-test of the links check (fixtures, no network)
links-test:
	sh scripts/check-links-test.sh

.PHONY: release-scripts-test
## release-scripts-test: tests of the release scripts: version policy, bundle and notes (#27 tests 14 and 15; no network, no daemon)
release-scripts-test:
	sh scripts/version-policy-test.sh
	sh scripts/release-bundle-test.sh

# actionlint is built with the project's toolchain and verified through the Go
# checksum database, like gitleaks.
$(ACTIONLINT):
	GOTOOLCHAIN=$$($(GO) env GOVERSION) GOBIN=$(CURDIR)/$(dir $(ACTIONLINT)) $(GO) install \
		github.com/rhysd/actionlint/cmd/actionlint@$(ACTIONLINT_VERSION)

## workflows: actionlint on all workflows, action pins, valid labels.json
# No shellcheck/pyflakes: the result must not depend on what is installed.
workflows: $(ACTIONLINT)
	$(ACTIONLINT) -shellcheck= -pyflakes=
	$(GO) run ./tools/check-action-pins
	jq empty .github/labels.json

## workflows-test: tests of the action pin check (fixtures, no network)
workflows-test:
	$(GO) test -count=1 ./tools/check-action-pins/

# Registry prefix and tag of the own images (docker-bake.hcl variables).
REGISTRY ?= ghcr.io/pklnx
# A CA bundle file for local image builds behind a TLS-inspecting proxy. When
# set, the bundle reaches the build only as the BuildKit secret "ca" (never a
# layer), and the build runs on the host network so HTTPS_PROXY (a
# predefined build argument, kept out of the image history) is reachable.
# CI leaves it empty.
NUNTIUS_BUILD_CA ?=
LOCAL_BUILD_OPTIONS = $(if $(NUNTIUS_BUILD_CA),-ca "$(NUNTIUS_BUILD_CA)" -host-network -https-proxy "$(HTTPS_PROXY)")

## images: build every own image (docker-bake.hcl) into the local Docker store
# The tool is the only local build path (tools/check-image-pins, local mode):
# it resolves the exact definition it will build, checks it, then runs the
# build itself with the same arguments and a cleaned environment. This
# Makefile names no build command of its own.
images:
	$(GO) run ./tools/check-image-pins -bake-local -version "$(VERSION)" -registry "$(REGISTRY)" $(LOCAL_BUILD_OPTIONS)

## image-test: smoke, health and reload tests of one built image (IMAGE=postfix)
image-test:
	bash scripts/image-test.sh $(IMAGE) $(REGISTRY)/$(if $(filter nuntius,$(IMAGE)),nuntius,nuntius-$(IMAGE)):$(VERSION)

## image-pins: every image, frontend and download pinned; packages: write only in release.yml
image-pins:
	$(GO) run ./tools/check-image-pins

## image-pins-test: tests of the image pin check (fixtures, no network)
image-pins-test:
	$(GO) test -count=1 ./tools/check-image-pins/

## image-scripts-test: tests of source checks, SOGo, edge addresses, wrapper failure cause, gate log waiting and the LICENSE/NOTICE copies (no Docker, no network)
image-scripts-test:
	python3 scripts/gate-log-wait-test.py
	python3 scripts/gate-crl-fixture-test.py
	sh scripts/check-source-test.sh
	bash scripts/nuntius-sogod-test.sh
	sh scripts/check-edge-addresses-test.sh
	sh scripts/nuntius-failure-cause-test.sh
	sh scripts/notice-copies-test.sh
