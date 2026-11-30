# imprimatur - dev front door. Run from the repository root:  make <target>
#
# The Go module is src/ (go.mod lives there), so every go command runs through
# `go -C src`. Build output lands in build/ at the root, one folder per OS and
# nothing else:
#
#   make build   build/{host-os}/impr
#   make cross   build/{os}/impr_{os}_{arch}[.exe] + build/checksums.txt
#
# The OS folder is macos, never darwin. Nothing here publishes: a release is
# built by GoReleaser (src/.goreleaser.yaml) in .github/workflows/release.yml.
MODULE    := src
GO        := go -C $(MODULE)
HOST_GOOS := $(shell go env GOOS 2>/dev/null)
HOST_OS   := $(if $(filter darwin,$(HOST_GOOS)),macos,$(HOST_GOOS))
EXE       := $(if $(filter windows,$(HOST_GOOS)),.exe,)
BIN       := build/$(HOST_OS)/impr
PKG       := ./cmd/impr
OS_DIRS   := build/macos build/linux build/windows build/freebsd build/archives build/checksums.txt

export GOPRIVATE ?= github.com/sangehq/*
export GONOSUMDB ?= github.com/sangehq/*

VERSION := $(shell git describe --tags --match 'v[0-9]*' --always --dirty 2>/dev/null || echo dev)
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
CLI_PKG := github.com/sangehq/imprimatur/src/internal/cli
LDFLAGS := -s -w -X $(CLI_PKG).version=$(VERSION) -X $(CLI_PKG).commit=$(COMMIT) -X $(CLI_PKG).date=$(DATE)

GOFILES_DIRS := $(MODULE)/cmd $(MODULE)/internal

# The fewest files `make check-build` must inspect in build/. Each build passes
# what it just wrote (build: targets.txt and the binary; cross: targets.txt,
# checksums.txt and one binary per target), so a check reading an empty or wrong
# directory fails instead of passing nothing.
BUILD_LAYOUT_MIN ?= 1

.PHONY: help build test test-all vet fmt fmt-check lint check cross check-build clean fuzz vuln notices notices-check tabler-check tabler-update tabler-vendor

# Each fuzzer runs this long in `make fuzz`; FUZZ_MIN is the fewest fuzzers it
# must find, so a rename that hides them fails instead of fuzzing nothing.
FUZZTIME ?= 30s
FUZZ_MIN ?= 10
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.9.0

help: ## list targets
	@grep -E '^[a-zA-Z_-]+:.*?##' $(MAKEFILE_LIST) | sed -E 's/:.*## /\t/' | sort

build: ## compile the host binary into build/{host-os}/impr
	@mkdir -p build/$(HOST_OS)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o ../$(BIN)$(EXE) $(PKG)
	@echo "built $(BIN)$(EXE)"
	@$(MAKE) --no-print-directory check-build BUILD_LAYOUT_MIN=2

test: ## run the suite with the race detector
	$(GO) test -race ./...

vet: ## go vet
	$(GO) vet ./...

fmt: ## gofmt every file in place
	gofmt -w $(GOFILES_DIRS)

fmt-check: ## fail if any file is not gofmt-clean
	@out="$$(gofmt -l $(GOFILES_DIRS))"; if [ -n "$$out" ]; then echo "not gofmt-clean:"; echo "$$out"; exit 1; fi

lint: ## golangci-lint (config in src/.golangci.yml)
	cd $(MODULE) && golangci-lint run ./...

check: fmt-check vet lint test ## every local gate

test-all: ## every gate and the counted end-to-end run, one command (scripts/test-all.sh)
	scripts/test-all.sh

cross: clean ## cross-build build/targets.txt into build/{os}/ with build/checksums.txt
	@grep -vE '^[[:space:]]*(#|$$)' build/targets.txt | while read -r os arch arm; do \
	  name=$$os; [ "$$os" = darwin ] && name=macos; \
	  suffix=$$arch; [ -n "$$arm" ] && suffix=armv$$arm; \
	  ext=; [ "$$os" = windows ] && ext=.exe; \
	  mkdir -p build/$$name; \
	  echo "build $$name/impr_$${name}_$$suffix$$ext"; \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch GOARM=$$arm $(GO) build -trimpath -ldflags '$(LDFLAGS)' \
	    -o ../build/$$name/impr_$${name}_$$suffix$$ext $(PKG) || exit 1; \
	done
	@cd build && find . -mindepth 2 -type f -name 'impr_*' | sed 's|^\./||' | sort | xargs shasum -a 256 > checksums.txt
	@echo "wrote build/checksums.txt"
	@$(MAKE) --no-print-directory check-build BUILD_LAYOUT_MIN=$$(( $$(grep -cvE '^[[:space:]]*(#|$$)' build/targets.txt) + 2 ))

check-build: ## fail when build/ holds anything but targets.txt, checksums.txt and the OS folders
	BUILD_LAYOUT_MIN=$(BUILD_LAYOUT_MIN) $(GO) test ./internal/guardtest -run 'TestBuildLayout$$' -count=1

clean: ## remove generated build output, keeping build/targets.txt
	rm -rf $(OS_DIRS)

fuzz: ## run every Fuzz function for FUZZTIME each (default 30s)
	@n=0; for pkg in $$($(GO) list ./...); do \
	  for f in $$($(GO) test -list '^Fuzz' $$pkg | grep '^Fuzz'); do \
	    n=$$((n+1)); echo "fuzz $$pkg $$f"; \
	    $(GO) test $$pkg -run '^$$' -fuzz "^$$f$$" -fuzztime $(FUZZTIME) || exit 1; \
	  done; \
	done; echo "fuzzed $$n targets"; [ $$n -ge $(FUZZ_MIN) ] || { echo "only $$n fuzzers found, want $(FUZZ_MIN)"; exit 1; }

vuln: ## report known vulnerabilities in the code paths impr uses (govulncheck)
	$(GO) run $(GOVULNCHECK) ./...

# The listing gonotices reads on stdin: the modules ./cmd/impr compiles (gonotices.ListFormat),
# for every release target in build/targets.txt, not only the host. golang.org/x/sys is compiled
# into the macOS and Windows binaries and not the Linux one, so a host-only listing made on a Mac
# failed CI on Linux (2026-11-30). gonotices.Parse drops the repeats.
NOTICES_LIST := grep -E '^[a-z]' build/targets.txt | while read -r os arch _; do \
	  GOOS=$$os GOARCH=$$arch $(GO) list -deps -f '{{if .Module}}{{if not .Module.Main}}{{.Module.Path}}{{"\t"}}{{.Module.Version}}{{"\t"}}{{.Module.Dir}}{{end}}{{end}}' $(PKG) || exit 1; \
	done

notices: ## rewrite third-party-notices-go.md from the Go modules ./cmd/impr compiles (module cache)
	$(NOTICES_LIST) | $(GO) run ./internal/tools/gonotices -root .. -goroot "$$(go env GOROOT)"

notices-check: ## fail when third-party-notices-go.md is out of date (scripts/test-all.sh runs it)
	$(NOTICES_LIST) | $(GO) run ./internal/tools/gonotices -check -root .. -goroot "$$(go env GOROOT)"

tabler-check: ## say whether a newer Tabler or Tabler Icons release is out (writes nothing)
	$(GO) run ./internal/tools/tablervendor -check -root ..

tabler-update: ## move the web UI to the newest Tabler + Tabler Icons; re-vendor, notices, hashes
	$(GO) run ./internal/tools/tablervendor -latest -root ..

tabler-vendor: ## re-vendor exactly what src/internal/web/assets/vendor/TABLER_VERSION pins
	$(GO) run ./internal/tools/tablervendor -root ..
