# Homebrew distribution

Users install the source-built formula with:

```sh
brew install lucianweber/tap/agenix-portable
```

The formula lives in [lucianweber/homebrew-tap](https://github.com/lucianweber/homebrew-tap).
Its canonical template is `packaging/homebrew/agenix-portable.rb.in` in this repository;
edit that template rather than the generated formula. The package is named
`agenix-portable`, and the installed executable is `agenix`. No Apple developer
account is needed. Go is a build dependency; it is not needed to run the executable.

## Automatic updates

After GoReleaser successfully publishes a stable `vMAJOR.MINOR.PATCH` release,
the release workflow's separate Homebrew job downloads the tagged source archive,
calculates its SHA-256, and renders the template. On a macOS runner it checks formula
style and audit rules, installs from source, and tests the version and an
encryption/decryption round trip using a disposable identity.

Only after validation does the job commit `Formula/agenix-portable.rb` directly to
the tap's `main` branch. No release archives or binaries are copied into the tap.
The formula fetches pinned Go modules and runs the existing pinned license generator
before the offline build. Notices and license texts are installed under the package's
documentation directory. Generated output is never committed.

Prereleases and draft releases do not update the formula; snapshot CI builds never
publish. An identical rerun creates no commit, and an older release cannot replace
a newer formula. An update failure fails the Homebrew job without removing the
published application release. Use **Re-run failed jobs** in GitHub Actions to retry
without rerunning GoReleaser. Expired credentials or tap branch restrictions appear
as explicit job failures.

## Publishing credential

The tap must be a public repository with an initialized `main` branch. The release
workflow requires an Actions secret named `HOMEBREW_TAP_TOKEN` in **agenix-portable**:

1. In GitHub account settings, create a fine-grained personal access token with
   resource owner `lucianweber`, selecting only the `homebrew-tap` repository.
2. Grant **Contents: Read and write**. No workflow or administration write access
   is needed. Set an expiration date and track when renewal is due.
3. Save the token in this repository's Settings → Secrets and variables → Actions
   as `HOMEBREW_TAP_TOKEN`. Never put it in a file, command argument, or chat.
4. Allow this identity to commit to the tap's `main` branch. If branch rules require
   pull requests, adjust the rules for this automation before enabling publishing.

For renewal, create a replacement token with the same restricted permissions,
replace the Actions secret, and revoke the old token. The ordinary `GITHUB_TOKEN`
is still used for application releases; it cannot write to the separate tap.

## Local verification

Python 3 and Homebrew are needed for packaging checks:

```sh
python3 -m unittest discover -s scripts -p 'test_homebrew.py'
python3 scripts/homebrew.py prepare v1.0.0 /tmp/agenix-homebrew
sh scripts/check-homebrew.sh /tmp/agenix-homebrew
```

Use a published stable tag. The check script creates a temporary local validation
tap and removes it and its installation on exit. The CI packaging job validates
the current template against the latest published stable release; publishing is
only performed by the release workflow.
