DIST := dist
BIN  := $(DIST)/clavisd
COVERAGE_PROFILE := $(DIST)/coverage.out

.PHONY: all build test lint clean

all: lint test build

$(DIST):
	@mkdir -p $@

build: | $(DIST)
	go build -o $(BIN) .

lint:
	golangci-lint run ./...

test: | $(DIST)
	go test -race -coverprofile=$(COVERAGE_PROFILE) ./...
	@go tool cover -func=$(COVERAGE_PROFILE) | tail -n 1
	@go tool cover -html=$(COVERAGE_PROFILE) -o $(DIST)/coverage.html
	@echo "coverage report: $(DIST)/coverage.html"

clean:
	rm -rf $(DIST)
