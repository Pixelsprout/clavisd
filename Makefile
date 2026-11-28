DIST := dist
VERSION := $(shell git describe --tags --always --dirty)
# One binary per operating system, so a build on one never replaces the binary of the other.
OSES := darwin linux
COVERAGE_PROFILE := $(DIST)/coverage.out
# Everything that decides the bytes of a binary is fixed here, so the same tag builds the same bytes on any
# machine and a release can be rebuilt and compared: the stock toolchain go.mod names, nothing from the
# environment or the user's go env file, no cgo, no build paths, no git state.
GOBUILD := GOTOOLCHAIN=go$(shell go list -m -f '{{.GoVersion}}') GOENV=off GOFLAGS= GOEXPERIMENT= CGO_ENABLED=0 \
	go build -trimpath -buildvcs=false -ldflags "-X main.version=$(VERSION)"

.PHONY: all build test lint vulncheck clean release sign

# all is what CI runs, in the same order; CI also runs test on macOS.
all: lint test vulncheck build

$(DIST):
	@mkdir -p $@

build: $(OSES:%=build-%)

build-%: | $(DIST)
	GOOS=$* $(GOBUILD) -o $(DIST)/$*/clavisd .

test: | $(DIST)
	go test -race -coverprofile=$(COVERAGE_PROFILE) ./...
	@go tool cover -func=$(COVERAGE_PROFILE) | tail -n 1
	@go tool cover -html=$(COVERAGE_PROFILE) -o $(DIST)/coverage.html
	@echo "coverage report: $(DIST)/coverage.html"

lint: $(OSES:%=lint-%)

# Each operating system has its own files, so each gets its own lint run.
lint-%:
	GOOS=$* golangci-lint run ./...

# vulncheck reports known vulnerabilities in the dependencies that the code actually reaches.
vulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

clean:
	rm -rf $(DIST)

# --- releases ---

# release builds the binaries for the release page, one per platform, named clavisd-<os>-<arch>.
PLATFORMS := linux-amd64 linux-arm64 darwin-amd64 darwin-arm64

release: $(PLATFORMS:%=release-%)

release-%:
	@mkdir -p $(DIST)/release
	GOOS=$(word 1,$(subst -, ,$*)) GOARCH=$(word 2,$(subst -, ,$*)) $(GOBUILD) -o $(DIST)/release/clavisd-$* .

# sign makes dist/release identical to the release page: the binaries from make release, the checksums CI
# published, and a signature over them. The published list must verify the local binaries, so a build that
# differs from the tag cannot be signed. Needs no Go: build in the sandbox, sign on the host with the key.
# Upload checksums.txt.asc by hand. TAG defaults to the newest tag on HEAD.
RELEASES := https://github.com/reznik99/clavisd/releases
TAG ?= $(shell git describe --tags --abbrev=0)
SHA256 := $(shell command -v sha256sum || echo shasum -a 256)

sign:
	curl -fsSL -o $(DIST)/release/checksums.txt $(RELEASES)/download/$(TAG)/checksums.txt
	cd $(DIST)/release && $(SHA256) -c checksums.txt
	cd $(DIST)/release && KEY=$$(git config user.signingkey); gpg --detach-sign --armor --yes $${KEY:+-u "$$KEY"} checksums.txt
	@echo "upload $(DIST)/release/checksums.txt.asc to $(RELEASES)/tag/$(TAG)"
