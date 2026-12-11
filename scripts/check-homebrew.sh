#!/bin/sh
# Validate a rendered candidate without changing the public tap.
set -eu
candidate=$1
if brew list --versions agenix-portable >/dev/null 2>&1; then
  echo "agenix-portable is already installed; run this check in a clean environment." >&2
  exit 1
fi
tap="agenix-validation/check-$$"
formula="$tap/agenix-portable"
cleanup() {
  brew uninstall --force "$formula" >/dev/null 2>&1 || true
  brew untrust --formula "$formula" >/dev/null 2>&1 || true
  brew untap "$tap" >/dev/null 2>&1 || true
}
brew tap-new --no-git "$tap"
trap cleanup EXIT
cp "$candidate/agenix-portable.rb" "$(brew --repository "$tap")/Formula/agenix-portable.rb"
brew trust --formula "$formula"
brew style "$formula"
brew audit --strict --formula "$formula"
brew install --build-from-source "$formula"
brew test "$formula"
