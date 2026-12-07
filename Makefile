.PHONY: build test cover lint demo clean

build:
	go build -o bin/mcp-guard ./cmd/mcp-guard
	go build -o bin/toy-mcp-server ./cmd/toy-mcp-server
	go build -o bin/demo-agent ./cmd/demo-agent

test:
	go test -race ./...

cover:
	go test -coverprofile=coverage.out ./internal/...
	go tool cover -func=coverage.out | tail -1

lint:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)
	go vet ./...

demo:
	./scripts/demo.sh | tee docs/demo-output.txt
	python3 scripts/render_terminal_svg.py docs/demo-output.txt docs/demo.svg "make demo (mcp-guard)"
	@command -v rsvg-convert >/dev/null && rsvg-convert -o docs/demo.png docs/demo.svg || echo "rsvg-convert not found; skipped PNG"

clean:
	rm -rf bin coverage.out
