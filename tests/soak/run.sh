#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

if [ $# -lt 3 ]; then
    echo "usage: tests/soak/run.sh BUILD MINUTES OUT [netvfs-soak options]" >&2
    exit 2
fi
if [ -z "${NETVFS_SOAK_BUS:-}" ]; then
    NETVFS_SOAK_BUS=1 exec dbus-run-session -- "$0" "$@"
fi

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
build=$(cd "$1" && pwd)
minutes=$2
mkdir -p "$3"
out=$(cd "$3" && pwd)
shift 3
prefix="netvfs-soak-$$"
log() {
    echo "-- soak: $*"
}

log "building the netvfs-soak and fake helper binaries"
(cd "$root/rust" && cargo build -q --release --locked -p netvfs-bridge --features test-bins \
    --bin netvfs-soak --bin netvfs-accounts-fake)
bins=$root/rust/target/release

. "$here/servers.sh"

log "soaking for $minutes minutes"
status=0
NETVFS_ACCOUNTS_HELPER="$bins/netvfs-accounts-fake" NETVFS_FAKE_ACCOUNTS="$table" \
    "$bins/netvfs-soak" --bridge "$build/libexec/netvfs/netvfs-bridge" --out "$out" --expect-locations 4 \
    --minutes "$minutes" "$@" || status=$?
for image in $images; do
    echo "server image: $image"
done >> "$out/summary.txt"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo '```'
        cat "$out/summary.txt"
        echo '```'
    } >> "$GITHUB_STEP_SUMMARY"
fi
exit $status
