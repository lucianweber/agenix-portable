# Identities and migration

agenix-portable supports native age PQ keys (`age1pq1…` public keys and `AGE-SECRET-KEY-PQ-1…` private identities), plus SSH Ed25519 and RSA keys for compatibility. Legacy native X25519 keys and plugins are unsupported. PQ keys use age's hybrid ML-KEM-768 + X25519 scheme; this is distinct from legacy X25519 keys.

Each named TOML recipient contains one public key. Groups may reference recipients or other groups. A manifest can contain both PQ and SSH keys, but each secret must resolve entirely to PQ recipients or entirely to SSH recipients. Mixed sets are rejected before any secret changes. Encrypting to SSH emits one warning per command because those keys are not PQ secure.

## Identity selection

Repeat `-i`/`--identity` to select files explicitly. Explicit files replace automatic discovery. Without `-i`, agenix-portable loads existing files in this order:

1. `~/.config/agenix/keys.txt`
2. `~/.config/agenix/keys.age`
3. `~/.ssh/id_rsa`
4. `~/.ssh/id_ed25519`

The native directory is an agenix-portable convention on both Linux and macOS. Neither age nor upstream agenix defines a native default location. XDG overrides and macOS Application Support are not searched. Other filenames require `-i`.

Native plaintext files accept one or more PQ identities, one per line, with blank lines and `#` comments. SSH files retain existing passphrase support. Formats are detected from contents, regardless of filename. Keep private files readable only by their owner (`chmod 600`). Never store private identities in a repository or the Nix store.

## Passphrase-protected native files

Provision a protected identity with age 1.4:

```sh
mkdir -p ~/.config/agenix
chmod 700 ~/.config/agenix
(umask 077; age-keygen | age -p -o ~/.config/agenix/keys.age)
```

The pipeline prints the public recipient to stderr. Store that recipient in TOML. `age -a -p` creates an armored container instead; both formats work. Use a fresh output path to avoid overwriting an existing identity. These external tools are only used during provisioning.

The decrypted container must contain native PQ identity text. Recipient-encrypted containers, nested containers, SSH contents, and legacy X25519 contents are unsupported. Input and decrypted identity contents are limited to 1 MiB. age's default scrypt work limit applies.

agenix-portable prompts through `/dev/tty` (or terminal stdin as a fallback), leaving piped plaintext available on stdin. Protected native files unlock only when attempting PQ decryption, then remain cached in memory for that command, including across a rekey of multiple secrets. Wrong passphrases or unavailable prompts fail the command. Use plaintext identities with restrictive permissions for unattended operations.

## Migrate SSH recipients to PQ

1. Generate and securely provision a PQ identity for every user or host that must decrypt a secret. Keep the existing SSH identities until migration is verified.
2. Replace that secret's entire SSH recipient set with the new PQ recipients in TOML, including any referenced groups. Keeping even one SSH recipient alongside PQ recipients is rejected.
3. Re-encrypt using the identities that decrypt the existing ciphertext:

   ```sh
   agenix -r -c ./agenix.toml -i ~/.ssh/id_ed25519
   ```

   Repeat `-i` if different secrets need different old identities. During a staged migration, supply old SSH and new PQ identity files as needed.

4. Verify decryption with the new identity:

   ```sh
   agenix -d secrets/password.age -i ~/.config/agenix/keys.txt
   ```

Use `--rekey` to apply recipient changes: an unchanged edit can skip re-encryption. Rekey always follows each secret's configured `armor` value. Replacement is atomic per file; a later failure can leave earlier files successfully migrated, so retain old keys until every file is verified.

Downstream decryption needs age 1.3 or later for native PQ support; age 1.4 is recommended. On NixOS, provision host PQ identities outside the Nix store, update the corresponding public recipient rules, and set string paths explicitly:

```nix
age.identityPaths = [ "/var/lib/agenix/keys.txt" ];
```

Boot-time decryption needs an identity usable without an interactive passphrase prompt. agenix-portable does not evaluate Nix rules or provision hosts.

Rekeying does not protect earlier copies recorded by an attacker, including ciphertext in Git history. Rotate the underlying secret values where historical exposure matters. See [age's PQ guidance](https://age-encryption.org/pq-warning).
