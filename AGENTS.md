# Repository Guidelines

## Project Structure & Module Organization

The executable entry point is `cmd/agenix/main.go`. Application behavior is split into focused packages under `internal/`: `app` coordinates commands, `cli` parses flags, `config` validates TOML rules, `ageio` handles encryption, and `identity`, `editor`, and `fileutil` provide supporting operations. Tests live beside their packages as `*_test.go`. Use `agenix.example.toml` as the configuration reference; CI and release automation live in `.github/workflows/`.

Keep platform-independent behavior in `internal/` and keep `main.go` limited to wiring, version information, and process exit handling. Do not add runtime dependencies on Nix or external `age` commands.

## Build, Test, and Development Commands

- `go build -o agenix ./cmd/agenix` builds the local CLI.
- `go run ./cmd/agenix --version` runs it without installing.
- `go test ./...` runs the complete unit test suite.
- `go test -race ./...` runs tests with race detection, as CI does.
- `go vet ./...` performs static checks.
- `gofmt -w .` formats Go files; `test -z "$(gofmt -l .)"` verifies formatting.
- `govulncheck ./...` checks reachable dependency vulnerabilities after installing the pinned tool version from CI.

Before submitting, run formatting, vet, race tests, and a local build. Changes affecting portability should also cross-compile with `CGO_ENABLED=0` for Linux and macOS on `amd64` and `arm64`.

## Coding Style & Naming Conventions

Follow idiomatic Go and `gofmt`; use tabs where Go formatting requires them. Package names should be short, lowercase, and singular. Exported identifiers require concise GoDoc comments. Prefer small functions, explicit error wrapping with `%w`, and table-driven tests for multiple cases. Keep CLI flags compatible with upstream agenix unless a deliberate incompatibility is documented.

## Testing Guidelines

Use Go's `testing` package and name tests `TestBehavior` in files ending `_test.go`. Add regression tests for failures as well as success paths, especially for atomic file writes, identity resolution, TOML validation, and armor conversion. No numeric coverage threshold is enforced; changed behavior must be meaningfully exercised.

## Commit & Pull Request Guidelines

History currently contains only `Initial commit`, so no established commit format exists. Use concise, imperative subjects such as `Validate duplicate secret paths`. Keep commits focused. Pull requests should explain user-visible behavior, compatibility impact, tests run, and linked issues. Include terminal output or screenshots only when CLI presentation changes.

## Security & Configuration

Never commit private keys or plaintext secrets. Treat `armor` in TOML as authoritative and default omitted values to `false`. Preserve atomic replacement semantics so failures cannot truncate existing ciphertext.
