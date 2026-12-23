# Everything builds offline from the vendored modules.
GO      ?= go
FUZZTIME ?= 60s
FLAGS   := -mod=vendor -trimpath -ldflags "-s -w"
# Windows keeps its symbols: Defender deleted the stripped scoring engine as a false alarm (docs/DECISIONS.md D48).
WINFLAGS := -mod=vendor -trimpath
export CGO_ENABLED := 0

.PHONY: all build linux windows freebsd test schema docs fuzz vet clean
all: build

build: linux windows freebsd

linux:
	GOOS=linux GOARCH=amd64 $(GO) build $(FLAGS) -o dist/linux/ ./cmd/...

windows:
	GOOS=windows GOARCH=amd64 $(GO) build $(WINFLAGS) -o dist/windows/ ./cmd/...

freebsd:
	GOOS=freebsd GOARCH=amd64 $(GO) build $(FLAGS) -o dist/freebsd/ ./cmd/...

schema:
	$(GO) run -mod=vendor ./cmd/bluefire schema > schema/scenario.schema.json

docs: schema
	$(GO) run -mod=vendor ./cmd/bluefire types --markdown > docs/CHECKS.md

vet:
	$(GO) vet -mod=vendor ./...
	GOOS=windows $(GO) vet -mod=vendor ./...
	GOOS=freebsd $(GO) vet -mod=vendor ./...

test: vet
	$(GO) test -mod=vendor ./...

fuzz:
	$(GO) test -mod=vendor ./internal/scenario -run '^$$' -fuzz FuzzLoad -fuzztime $(FUZZTIME)

clean:
	rm -rf dist
