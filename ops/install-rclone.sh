#!/bin/sh
# Install rclone, pinned by version and SHA-256 (docs/06 §6, the upload client; step h3).
# The checksum is from rclone's signed SHA256SUMS for this version
# (https://downloads.rclone.org/v1.76.0/SHA256SUMS); a download that doesn't match is
# deleted and nothing is installed. Installs ~/.local/bin/rclone (on the timers' PATH).
# Usage (from the repo's top folder):  sh ops/install-rclone.sh
set -eu
VERSION=v1.76.0
SHA256=b00f00b3266c3764413afe599d3ec316f6f43b3e0ea8a0bc1d186d2133e46df7
ZIP=rclone-$VERSION-linux-amd64.zip
DEST=$HOME/.local/bin

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/$ZIP" "https://downloads.rclone.org/$VERSION/$ZIP"
got=$(sha256sum "$tmp/$ZIP" | cut -d' ' -f1)
[ "$got" = "$SHA256" ] || { echo "install-rclone: checksum MISMATCH ($got); nothing installed" >&2; exit 1; }
echo "checksum ok ($SHA256)"
python3 -m zipfile -e "$tmp/$ZIP" "$tmp/x"
mkdir -p "$DEST"
install -m 755 "$tmp/x/rclone-$VERSION-linux-amd64/rclone" "$DEST/rclone"
"$DEST/rclone" version | head -1
