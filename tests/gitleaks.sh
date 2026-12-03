#!/bin/sh
# Secret scan with gitleaks (design doc §4.6; ADELL ch. 13: no secret reaches Git).
# One pinned version and checksum, used by both CI and the local pre-commit hook.
# The binary is downloaded once from the gitleaks GitHub release, checked against
# its published SHA-256, and cached; a mismatch stops the scan.
# Rules: all gitleaks defaults, plus the one allowlist in .gitleaks.toml.
#
# Usage (from the repo's top folder):
#   sh tests/gitleaks.sh history   # every commit (CI)
#   sh tests/gitleaks.sh staged    # what is about to be committed (pre-commit hook)
set -eu
VERSION=8.30.1
SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  # gitleaks_8.30.1_linux_x64.tar.gz
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/netops-lab/gitleaks-$VERSION"
BIN="$CACHE/gitleaks"

if [ ! -x "$BIN" ]; then
    mkdir -p "$CACHE"
    TGZ="$CACHE/gitleaks.tgz"
    curl -sSfL -o "$TGZ" \
        "https://github.com/gitleaks/gitleaks/releases/download/v$VERSION/gitleaks_${VERSION}_linux_x64.tar.gz"
    echo "$SHA256  $TGZ" | sha256sum -c - >/dev/null
    tar -xzf "$TGZ" -C "$CACHE" gitleaks
fi

case "${1:-}" in
    history) exec "$BIN" git . --redact --verbose --no-banner --config .gitleaks.toml ;;
    staged)  exec "$BIN" git --pre-commit --staged --redact --verbose --no-banner --config .gitleaks.toml ;;
    *) echo "usage: sh tests/gitleaks.sh history|staged" >&2; exit 2 ;;
esac
