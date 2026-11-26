.PHONY: test build fmt vet check lock

test:
	go test ./...
build:
	CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o bin/reprobe ./cmd/reprobe
fmt:
	gofmt -w cmd internal
vet:
	go vet ./...
check: fmt vet test build
lock:
	nix flake lock
