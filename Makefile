DIST := dist
VERSION := $(shell git describe --tags --always --dirty)
# One binary per operating system, so a build on one never replaces the binary of the other.
OSES := darwin linux
COVERAGE_PROFILE := $(DIST)/coverage.out

.PHONY: all build test lint vulncheck release clean

# all is what CI runs, in the same order; CI also runs test on macOS.
all: lint test vulncheck build

$(DIST):
	@mkdir -p $@

build: $(OSES:%=build-%)

# CGO_ENABLED=0: the binary is the same on whichever machine builds it.
build-%: | $(DIST)
	CGO_ENABLED=0 GOOS=$* go build -ldflags "-X main.version=$(VERSION)" -o $(DIST)/$*/clavisd .

# release builds the binaries for the release page, one per platform, named clavisd-<os>-<arch>.
PLATFORMS := linux-amd64 linux-arm64 darwin-amd64 darwin-arm64

release: $(PLATFORMS:%=$(DIST)/release/clavisd-%)

$(DIST)/release/clavisd-%:
	@mkdir -p $(@D)
	CGO_ENABLED=0 GOOS=$(word 1,$(subst -, ,$*)) GOARCH=$(word 2,$(subst -, ,$*)) go build -ldflags "-X main.version=$(VERSION)" -o $@ .

lint: $(OSES:%=lint-%)

# Each operating system has its own files, so each gets its own lint run.
lint-%:
	GOOS=$* golangci-lint run ./...

# vulncheck reports known vulnerabilities in the dependencies that the code actually reaches.
vulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

test: | $(DIST)
	go test -race -coverprofile=$(COVERAGE_PROFILE) ./...
	@go tool cover -func=$(COVERAGE_PROFILE) | tail -n 1
	@go tool cover -html=$(COVERAGE_PROFILE) -o $(DIST)/coverage.html
	@echo "coverage report: $(DIST)/coverage.html"

clean:
	rm -rf $(DIST)
