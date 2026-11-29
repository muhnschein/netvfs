#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

if [ $# -lt 1 ]; then
    echo "usage: tests/interop/bridge/run.sh BUILD" >&2
    exit 2
fi
if [ -z "${NETVFS_BRIDGE_FAULTS_BUS:-}" ]; then
    NETVFS_BRIDGE_FAULTS_BUS=1 exec dbus-run-session -- sh "$0" "$@"
fi

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
build=$(cd "$1" && pwd)
prefix="netvfs-bridge-faults-$$"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
log() {
    echo "-- bridge interop: $*"
}

. "$root/tests/soak/servers.sh"

sanitizers=$(ldd "$NETVFS_BRIDGE_FFI" | awk '/lib(asan|ubsan)\.so/ { print $3 }' | sort | paste -sd: -)
if [ -n "$sanitizers" ]; then
    host=$(rustc -vV | sed -n 's/^host: //p' | tr a-z- A-Z_)
    export "CARGO_TARGET_${host}_RUNNER=env LD_PRELOAD=$sanitizers"
fi
log "the bridge under network faults"
cd "$root/rust"
NETVFS_BRIDGE_FAULTS_ACCOUNTS="$table" cargo test --locked -q -p netvfs-bridge --features testing,test-bins \
    --test faults
