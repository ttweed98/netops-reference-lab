#!/bin/sh
# Install gnmic on the lab host, pinned by version and SHA-256 (docs/07, step a: the proofs on
# br1). The observability stack runs gnmic as a container image pinned by digest (step d); this
# copy is for proofs and checks from the host.
# The checksum is from the release's checksums.txt
# (https://github.com/openconfig/gnmic/releases/download/v0.50.0/checksums.txt); a download that
# doesn't match is deleted and nothing is installed. Installs ~/.local/bin/gnmic.
# Usage (from the repo's top folder):  sh ops/install-gnmic.sh
set -eu
VERSION=0.50.0
SHA256=86b39675a0677f5a7ff6ed235630bd0f914c47d6181f0c0802f174134e44319e
TGZ=gnmic_${VERSION}_Linux_x86_64.tar.gz
DEST=$HOME/.local/bin

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/$TGZ" "https://github.com/openconfig/gnmic/releases/download/v$VERSION/$TGZ"
got=$(sha256sum "$tmp/$TGZ" | cut -d' ' -f1)
[ "$got" = "$SHA256" ] || { echo "install-gnmic: checksum MISMATCH ($got); nothing installed" >&2; exit 1; }
echo "checksum ok ($SHA256)"
tar -xzf "$tmp/$TGZ" -C "$tmp" gnmic
mkdir -p "$DEST"
install -m 755 "$tmp/gnmic" "$DEST/gnmic"
"$DEST/gnmic" version | head -1
