# Repository Guidelines

## Project Structure & Module Organization

The executable starts at `cmd/agenix/main.go`. Focused packages under `internal/` handle commands, flags, TOML validation, encryption, identities, editors, and files. Tests live beside packages as `*_test.go`. Configuration examples and automation live in `agenix.example.toml` and `.github/workflows/`.

Keep `main.go` limited to wiring and exit handling. Do not add runtime dependencies on Nix or external `age` commands.

## Build, Test, and Development Commands

- `go build -o agenix ./cmd/agenix` builds the local CLI.
- `go run ./cmd/agenix --version` runs it without installing.
- `go test ./...` runs the complete unit test suite.
- `go test -race ./...` runs tests with race detection, as CI does.
- `go vet ./...` performs static checks.
- `gofmt -w .` formats Go files; `test -z "$(gofmt -l .)"` verifies formatting.
- `govulncheck ./...` checks reachable dependency vulnerabilities after installing the pinned tool version from CI.

Before submitting, run formatting, vet, race tests, and a build. Cross-compile portability changes for supported targets.

## Coding Style & Naming Conventions

Follow idiomatic Go and `gofmt`. Use short, lowercase, singular package names and document exported identifiers. Prefer small functions, `%w` error wrapping, and table-driven tests. Keep flags compatible with upstream agenix unless documented otherwise.

## Testing Guidelines

Use Go's `testing` package and `TestBehavior` names in `*_test.go`. Cover failure and success paths, especially atomic writes, identity resolution, TOML validation, and armor conversion. No numeric coverage threshold is enforced.

## Commit & Pull Request Guidelines

Use concise, imperative commit subjects such as `Validate duplicate secret paths` and keep commits focused. Pull requests should describe behavior, compatibility impact, tests, and linked issues. Include terminal output or screenshots only for presentation changes.

## Security & Configuration

Never commit private keys or plaintext secrets. Treat `armor` in TOML as authoritative and default omitted values to `false`. Preserve atomic replacement semantics so failures cannot truncate existing ciphertext.

## Release License Packaging

GoReleaser runs `scripts/generate-release-licenses.sh` before packaging. It invokes `github.com/google/go-licenses/v2@v2.0.1` with `go run`; do not install it or add it to `go.mod`. The script allows Apache-2.0, BSD-3-Clause, and MIT, stages output in ignored `release/`, and adds the Go standard-library license. Archives, `.deb`, and `.rpm` must contain `THIRD_PARTY_NOTICES.md` and `LICENSES/`. Never commit generated output.
