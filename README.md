# agenix-portable

![GitHub Release](https://img.shields.io/github/v/release/lucianweber/agenix-portable)
![GitHub License](https://img.shields.io/github/license/lucianweber/agenix-portable)
![GitHub Downloads](https://img.shields.io/github/downloads/lucianweber/agenix-portable/total)

A standalone [agenix](https://github.com/ryantm/agenix) CLI for Linux and macOS, using the official age Go library. It uses TOML rules and needs no Nix or external age command at runtime. An editor is required for interactive edits.

## Install

With homebrew: `brew install lucianweber/tap/agenix-portable`

Alternatively, download a binary or Linux `.deb`/`.rpm` from [Releases](https://github.com/lucianweber/agenix-portable/releases/latest), or install with Go 1.27.4 or newer:

```sh
go install github.com/lucianweber/agenix-portable/cmd/agenix@latest
```

## Setup

Generate a native post-quantum identity with `age-keygen` 1.4 (a one-time provisioning tool):

```sh
mkdir -p ~/.config/agenix
chmod 700 ~/.config/agenix
age-keygen -o ~/.config/agenix/keys.txt
```

Create `agenix.toml`, replacing the placeholder with the public key printed by `age-keygen`:

```toml
version = 1

[recipients]
me = "age1pq1..."

[secrets.password]
file = "secrets/password.age"
recipients = ["me"]
```

Paths are relative to the config directory; `armor` defaults to `false`. See [the example](agenix.example.toml) for groups.

## Use

```sh
agenix -e secrets/password.age  # create or edit
agenix -d secrets/password.age  # decrypt to stdout
agenix -r                      # rekey all secrets
```

Piped input to `--edit` supplies the plaintext. Interactive editing uses `$EDITOR`, then `$VISUAL`, then `nano`.

Use `-c FILE` for another config, `-i FILE` for explicit identities (repeatable), and `--help` for all options. Native identities are discovered in `~/.config/agenix/keys.txt` and `keys.age`; existing SSH workflows remain supported. See [identities and migration](docs/identities.md) for encrypted keys, discovery, and SSH-to-PQ migration.

## Development

```sh
go test -race ./...
go vet ./...
go build -o agenix ./cmd/agenix
```

Homebrew publishing and credential maintenance are documented in [the Homebrew guide](docs/homebrew.md).

## License

[BSD 3-Clause](LICENSE).
