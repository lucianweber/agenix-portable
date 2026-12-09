#!/bin/sh

set -eu

go_licenses="github.com/google/go-licenses/v2@v2.0.1"
output_dir="release"
licenses_dir="$output_dir/dependency-licenses"
notices_file="$output_dir/THIRD_PARTY_NOTICES.md"
notices_tmp="$output_dir/.THIRD_PARTY_NOTICES.md.tmp"

rm -rf release
mkdir -p "$output_dir"
trap 'rm -f "$notices_tmp"' EXIT

go run "$go_licenses" check ./cmd/agenix \
	--allowed_licenses=Apache-2.0,BSD-3-Clause,MIT

go run "$go_licenses" save ./cmd/agenix \
	--ignore=github.com/lucianweber/agenix-portable \
	--save_path="$licenses_dir"

mkdir -p "$licenses_dir/go.dev"
go_license="$(go env GOROOT)/LICENSE"
if [ ! -f "$go_license" ]; then
	# Some package managers omit GOROOT/LICENSE. Go subrepositories use the
	# same Go Authors BSD-3-Clause text, and x/crypto is already in this bundle.
	go_license="$licenses_dir/golang.org/x/crypto/LICENSE"
fi
cp "$go_license" "$licenses_dir/go.dev/LICENSE"

go run "$go_licenses" report ./cmd/agenix \
	--ignore=github.com/lucianweber/agenix-portable \
	--template=./scripts/third-party-notices.tpl >"$notices_tmp"

printf '| `Go standard library` | `%s` | BSD-3-Clause | Bundled in `LICENSES/go.dev/LICENSE` |\n' \
	"$(go env GOVERSION)" >>"$notices_tmp"
mv "$notices_tmp" "$notices_file"
