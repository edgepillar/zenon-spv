.PHONY: help build test test-fast fuzz bench vet lint fmt cover fixtures clean

PYTHON ?= python3
FUZZTIME ?= 10s

help:
	@echo "Targets:"
	@echo "  make build      Build the zenon-spv and fetch-bundle binaries"
	@echo "  make test       Run the test suite"
	@echo "  make test-fast  Run the short Go suite across native core packages"
	@echo "  make fuzz       Fuzz every target in turn (FUZZTIME=10s per target)"
	@echo "  make bench      Repeat native verification benchmarks"
	@echo "  make vet        go vet ./..."
	@echo "  make lint       golangci-lint run"
	@echo "  make fmt        gofmt -w ."
	@echo "  make cover      Test with coverage report"
	@echo "  make fixtures   Regenerate internal/testdata JSON fixtures"
	@echo "  make clean      Remove build artifacts"

build:
	go build -o zenon-spv ./cmd/zenon-spv
	go build -o fetch-bundle ./cmd/fetch-bundle

# Go ends a package after 10 minutes by default. internal/conformance can need more.
test:
	go test -timeout=30m ./...

test-fast:
	$(PYTHON) -I -B tools/test-fast.py

fuzz:
	$(PYTHON) -I -B tools/fuzz-all.py --fuzztime $(FUZZTIME)

bench:
	go test -run '^$$' -bench '^(BenchmarkNativeClient|BenchmarkRetainedCapacity|BenchmarkFlatContent|BenchmarkContentHashOrdering|BenchmarkEnvelopeHash)$$' -benchmem -count=5 ./internal/conformance

vet:
	go vet ./...

lint:
	golangci-lint run

fmt:
	gofmt -w .

cover:
	go test -timeout=30m -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

fixtures:
	go run ./internal/testdata/genfixtures.go

clean:
	rm -f zenon-spv fetch-bundle coverage.out coverage.html
