#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
version=1:11.0.3+ds-2ubuntu2
url=https://launchpadlibrarian.net/875888496/qemu-user_11.0.3+ds-2ubuntu2_amd64.deb
sha256=5e54f8ae25e85292d0c398ff06ba16fbdb2413b79c8846bf3fcb61acc6208ec8
mkdir -p "$1"
dir=$(cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 -o "$work/qemu-user.deb" "$url"
echo "$sha256  $work/qemu-user.deb" | sha256sum -c --quiet -
dpkg-deb --fsys-tarfile "$work/qemu-user.deb" | tar -x -C "$work" ./usr/bin/qemu-aarch64
install -m 755 "$work/usr/bin/qemu-aarch64" "$dir/qemu-aarch64"
"$dir/qemu-aarch64" --version | grep -F "(Debian $version)"
