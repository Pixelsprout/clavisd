DIST := dist
VERSION := $(shell git describe --tags --always --dirty)
# One binary per operating system, so a build on one never replaces the binary of the other.
OSES := darwin linux
COVERAGE_PROFILE := $(DIST)/coverage.out

.PHONY: all build test lint clean

all: lint test build

$(DIST):
	@mkdir -p $@

build: $(OSES:%=build-%)

# CGO_ENABLED=0: the binary is the same on whichever machine builds it.
build-%: | $(DIST)
	CGO_ENABLED=0 GOOS=$* go build -ldflags "-X main.version=$(VERSION)" -o $(DIST)/$*/clavisd .

lint: $(OSES:%=lint-%)

# Each operating system has its own files, so each gets its own lint run.
lint-%:
	GOOS=$* golangci-lint run ./...

test: | $(DIST)
	go test -race -coverprofile=$(COVERAGE_PROFILE) ./...
	@go tool cover -func=$(COVERAGE_PROFILE) | tail -n 1
	@go tool cover -html=$(COVERAGE_PROFILE) -o $(DIST)/coverage.html
	@echo "coverage report: $(DIST)/coverage.html"

clean:
	rm -rf $(DIST)
