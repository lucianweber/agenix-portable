# 🔐 agenix-go

This is a standalone implementation of the [agenix](https://github.com/ryantm/agenix) cli and can therefore be used on Linux and MacOS systems that do not have a Nix environment.

> I am using NixOS on my servers, but my development machines are still running regular Linux and MacOS. So far, this meant that I could only change my agenix secrets on one of the actual NixOS machines, since I couldn't edit or rekey my agenix files elsewhere. This project aims to solve this.

The project uses the official [`filippo.io/age`](https://filippo.io/age/) Go library for encryption.

However, one tradeoff was necessary to make this project fully standalone. The configuration of identities has now been moved to a TOML file as fully parsing nix configuration, would have either required a full dependency on Nix or error-prone custom parsing logic.

## Installation

Install with a supported Go toolchain:

```sh
go install github.com/lucianweber/agenix-go/cmd/agenix@latest
```

Alternatively, download a Linux or macOS archive from the GitHub releases page, or build from source:

```sh
go build -o agenix ./cmd/agenix
```

The resulting binary has no runtime dependency on Go or Nix. An external editor is required only for interactive `--edit` operations.

## Configuration

Create `agenix.toml` in the directory where commands will run. See [agenix.example.toml](./agenix.example.toml).

**Identities** are the named public SSH keys that will be used to encrypt a secret. The corresponding private key is supplied to `agenix -i` when the secret needs to be decrypted. If no identity is specified, agenix-go will try to use `~/.ssh/id_rsa` and `~/.ssh/id_ed25519`.

**Groups** can contain identity names or other groups. Cycles, unknown names, duplicate secret paths, invalid keys, path traversal, and unknown TOML fields are rejected before any encrypted file is changed.

**Secret paths** are relative to the directory containing `agenix.toml` and must remain within that directory. This makes the configuration and encrypted files portable as one repository tree.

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
[identities]
alice = "ssh-ed25519 AAAA..."
server = "ssh-ed25519 AAAA..."

[secrets."database-password"]
file = "database-password.age"
identities = ["alice", "server"]
armor = true
```

The CLI does not evaluate or automatically convert arbitrary Nix expressions.

## Usage

Create or edit a secret with `$EDITOR`:

```sh
export EDITOR="vim"
agenix -e secrets/database-password.age -i ~/.ssh/id_ed25519
```

`$EDITOR` may contain quoted arguments, but shell operators and expansions are
not evaluated. The encrypted file is left unchanged if the editor fails.

Create or replace a secret from standard input:

```sh
printf '%s' 'correct horse battery staple' | \
  agenix -e secrets/database-password.age
```

Decrypt to standard output:

```sh
agenix -d secrets/database-password.age -i ~/.ssh/id_ed25519
```

Re-encrypt every existing configured secret with the current identities and
armor settings:

```sh
agenix -r -i ~/.ssh/id_ed25519
```

Choose a different configuration with `-c`/`--config`. Resolution order is:

1. `--config FILE`
2. `AGENIX_CONFIG`
3. The legacy `RULES` environment variable
4. `./agenix.toml`

The CLI deliberately does not search parent directories.

## Security notes

- Cleartext is placed in a mode `0700` temporary directory and mode `0600`
  file during edit and rekey operations, then removed. Modern filesystems do
  not provide a reliable guarantee of physical secure erasure.
- Encrypted output is written and completed in the destination directory before
  atomically replacing the old file. Validation, editor, decryption, and
  encryption failures leave the previous ciphertext untouched.
- Public keys and age ciphertext are safe to commit, but anyone with repository
  write access can replace a ciphertext with content encrypted to the public
  identities. Review encrypted-file changes together with configuration changes.
- The age SSH recipient format does not use `ssh-agent`. Passphrase-protected
  keys are prompted through `/dev/tty`, so redirected standard input remains
  available for secret data.
- Editors can retain plaintext through swap files, backups, history, plugins, or
  crash recovery. Configure the chosen editor appropriately for secret editing.

## Development

```sh
go test ./...
go test -race ./...
go vet ./...
```
