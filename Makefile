BINARY  := routelookup
PKG     := github.com/rtlbd/routelookup
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X $(PKG)/internal/version.Version=$(VERSION) \
	-X $(PKG)/internal/version.Commit=$(COMMIT) \
	-X $(PKG)/internal/version.Date=$(DATE)

.PHONY: all build test race vet fmt lint check smoke-live run serve docker docker-run compose clean

all: check build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) .

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -s -w .

lint:
	go run honnef.co/go/tools/cmd/staticcheck@latest ./...

smoke-live: build
	scripts/smoke-live.sh ./bin/$(BINARY)

check: vet test race
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)

run: build
	./bin/$(BINARY) $(ARGS)

serve: build
	./bin/$(BINARY) serve

docker:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) -t $(BINARY):$(VERSION) -t $(BINARY):latest .

docker-run: docker
	docker run --rm -p 127.0.0.1:8080:8080 -e ROUTELOOKUP_ALLOW_PUBLIC=true $(BINARY):latest

compose:
	docker compose up --build -d

clean:
	rm -rf bin/
