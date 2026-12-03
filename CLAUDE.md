# lockrisk

A Go CLI plus a composite GitHub Action that flags supply-chain risk signals in lockfile changes.
Module `github.com/crowbett/lockrisk`, Go 1.27. Signal reference: `docs/signals.md`.

## Rules
- Zero third-party Go dependencies. A supply-chain tool must not grow its own supply chain.
- Use only keyless public sources (npm registry, proxy.golang.org, index.crates.io, pypi.org, deps.dev, OSV). Never add a source that needs an API key.
- The User-Agent is `lockrisk/<version>`: no username, email or repo URL in outbound requests.
- Never fail silently. A lookup that fails becomes an `Unchecked` entry, and a truncated table says so. JSON output is never truncated.
- Signal names are a public interface (JSON `signal` field, docs). Don't rename them; add new ones.
- Tests never hit the network. Use the httptest fakes (`registry_test.go`, `cmd/lockrisk/main_test.go`). Only the CI `action` job uses live registries.
- Keep each source file under 1000 lines.

## Gate
`golangci-lint run ./... && go vet ./... && go test -race -count=1 ./...`. Run `actionlint` after editing workflows.
