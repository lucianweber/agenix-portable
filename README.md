# 🔐 agenix-go

This is a standalone implementation of the [agenix](https://github.com/ryantm/agenix) cli and can therefore be used on Linux and MacOS systems that do not have a Nix environment.

> I am using NixOS on my servers, but my development machines are still running regular Linux and MacOS. So far, this meant that I could only change my agenix secrets on one of the actual NixOS machines, since I couldn't edit or rekey my agenix files elsewhere. This project aims to solve this.

The project uses the official [`filippo.io/age`](https://filippo.io/age/) Go library for encryption.

However, one tradeoff was necessary to make this project fully standalone: The configuration has now been moved to a TOML file as fully parsing nix configuration, would have either required a full dependency on Nix or error-prone custom parsing logic.

## Installation

Install with a supported Go toolchain:

```sh
go install github.com/lucianweber/agenix-go/cmd/agenix@latest
```

Alternatively, download a Linux or macOS archive from the GitHub releases page. Linux releases also provide `.deb` and `.rpm` packages. To build from source:

```sh
go build -o agenix ./cmd/agenix
```

The resulting binary has no runtime dependency on Go or Nix. An external editor is required only for interactive `--edit` operations.

## Configuration

Create `agenix.toml` in the directory where commands will run. See [agenix.example.toml](./agenix.example.toml).

▶ **Recipients** are the named public SSH keys that will be used to encrypt a secret. The corresponding private key is supplied to `agenix -i` when the secret needs to be decrypted. If no identity is specified, agenix-go will try to use `~/.ssh/id_rsa` and `~/.ssh/id_ed25519`.

▶ **Groups** can contain recipient names or other groups. Cycles, unknown names, duplicate secret paths, invalid keys, path traversal, and unknown TOML fields are rejected before any encrypted file is changed.

▶ **Secret paths** are relative to the directory containing `agenix.toml` and must remain within that directory. This makes the configuration and encrypted files portable as one repository tree.

### Migrating encryption rules

An original rule such as:

```nix
{
  "database-password.age" = {
    publicKeys = [ alice server ];
    armor = true;
  };
}
```

becomes:

```toml
[recipients]
alice = "ssh-ed25519 AAAA..."
server = "ssh-ed25519 AAAA..."

[secrets."database-password"]
file = "database-password.age"
recipients = ["alice", "server"]
armor = true
```

The CLI does not evaluate or automatically convert arbitrary Nix expressions.

## Usage

Create or edit a secret with your preferred editor:

```sh
export EDITOR="nano"
agenix -e secrets/database-password.age -i ~/.ssh/id_ed25519
```

For interactive edits, agenix-go uses `$EDITOR`, then `$VISUAL`, then `nano` from
`$PATH`. `EDITOR` and `VISUAL` may contain quoted arguments, but shell operators
and expansions are not evaluated. The encrypted file is left unchanged if the
editor cannot be found or exits unsuccessfully.

Create or replace a secret from standard input:

```sh
printf '%s' 'correct horse battery staple' | \
  agenix -e secrets/database-password.age
```

Decrypt to standard output:

```sh
agenix -d secrets/database-password.age -i ~/.ssh/id_ed25519
```

Re-encrypt every existing configured secret with the current recipients and armor settings:

```sh
agenix -r -i ~/.ssh/id_ed25519
```

Choose a different configuration with `-c`/`--config`. Resolution order is:

1. `--config FILE`
2. `AGENIX_CONFIG`
3. The legacy `RULES` environment variable
4. `./agenix.toml`

The CLI deliberately does not search parent directories.

## Development

```sh
go test ./...
go test -race ./...
go vet ./...
```

## License

agenix-go is distributed under the [BSD 3-Clause License](./LICENSE).

## Included libraries and licenses

The standalone binary includes the Go standard library and the following Go
modules:

| Library | License |
| --- | --- |
| `filippo.io/age` | BSD-3-Clause |
| `filippo.io/edwards25519` | BSD-3-Clause |
| `filippo.io/hpke` | BSD-3-Clause |
| `github.com/google/shlex` | Apache-2.0 |
| `github.com/pelletier/go-toml/v2` | MIT |
| `golang.org/x/crypto` | BSD-3-Clause |
| `golang.org/x/sys` | BSD-3-Clause |
| `golang.org/x/term` | BSD-3-Clause |
| Go standard library | BSD-3-Clause |

Release packaging runs
[`go-licenses`](https://github.com/google/go-licenses) v2.0.1 directly through
`go run`; the tool is not installed in the repository or added to `go.mod`. It
validates the permitted dependency licenses and generates the exact versioned
third-party notice and license bundle at release time. The Go toolchain's
standard-library license is added separately because `go-licenses` does not
export it.

Every release archive, `.deb`, and `.rpm` includes `THIRD_PARTY_NOTICES.md` and
the complete generated `LICENSES/` tree. These files are staged under the
ignored `.release/` directory and are intentionally not committed.
