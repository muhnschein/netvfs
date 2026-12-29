#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
usage() {
    cat >&2 << 'EOF'
Usage: rust-mutants.sh diff <base revision> [<ffi-libs.sh dir> [<k>/<n>]]
Usage: rust-mutants.sh crate <package> [<ffi-libs.sh dir> [<k>/<n>]]
Usage: rust-mutants.sh interop <package> <base revision | all> <k>/<n> <command>
Usage: rust-mutants.sh shards <base revision> <mutants per shard> <most shards>
Usage: rust-mutants.sh shards-for <mutants> <mutants per shard> <most shards>
Usage: rust-mutants.sh packages <package | all>
EOF
    exit 2
}
[ $# -ge 2 ] || usage
mode=$1
shift
root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
started=""
finish() {
    for prefix in $started; do
        docker ps -aq --filter "name=^$prefix-" | xargs -r docker rm -f >/dev/null 2>&1 || true
    done
    [ -z "${smb_work:-}" ] || rm -rf "$smb_work"
    [ -z "${webdav_work:-}" ] || rm -rf "$webdav_work" 2>/dev/null || true
    rm -rf "$tmp"
}
trap finish EXIT
trap 'exit 1' INT TERM

changed_since() {
    if ! git -C "$root" diff "$1...HEAD" -- 'rust/*.rs' ':!rust/fuzz' ':!rust/vendor' > "$tmp/diff"; then
        echo "rust-mutants: no diff since $1" >&2
        exit 1
    fi
    if [ ! -s "$tmp/diff" ]; then
        echo "no Rust source changed since $1"
        return 1
    fi
    sed -i -e 's|^--- a/rust/|--- a/|' -e 's|^+++ b/rust/|+++ b/|' "$tmp/diff"
}

use_ffi_libs() {
    libs=$(cd "$1" && pwd)
    lib=$libs/lib
    export NETVFS_BRIDGE_FFI="$lib/netvfs/libnetvfs-bridge-ffi.so"
    export NETVFS_BRIDGE_FFI_FAKE="$lib/libnetvfs-bridge-ffi-fake.so"
    export NETVFS_BACKEND_PATH="$lib/netvfs/test-backends"
    export NETVFS_RS_LIB="$libs/rust-target/rs-test/libnetvfs_rs.so"
    export NETVFS_TRANSLATIONS="$libs/translations"
    export QT_QPA_PLATFORM=offscreen
}

interop_servers() {
    case "$1" in
    netvfs-sftp)
        [ -z "${NETVFS_SFTP_INTEROP_CONFIG:-}" ] || return 0
        echo "starting the SFTP interop servers for $1"
        setting=$(NETVFS_SFTP_SERVERS_ONLY=1 "$root/tests/interop/sftp/run.sh" "$2" | tail -n 1)
        case "$setting" in
            NETVFS_SFTP_INTEROP_CONFIG=?*) export "${setting?}" ;;
            *) echo "the SFTP interop servers did not start"; exit 1 ;;
        esac
        started="$started $(python3 -c 'import json, sys
print(json.load(open(sys.argv[1]))["servers"]["o103"]["container"].rsplit("-", 1)[0])' "$NETVFS_SFTP_INTEROP_CONFIG")"
        ;;
    netvfs-smb)
        [ -z "${NETVFS_INTEROP_SMB_PREFIX:-}" ] || return 0
        echo "starting the SMB interop servers for $1"
        NETVFS_SMB_SERVERS_ONLY=1 "$root/tests/interop/smb/run.sh" "$2" > "$tmp/smb-servers"
        grep '^NETVFS_INTEROP_SMB_' "$tmp/smb-servers" > "$tmp/smb-settings" || true
        while IFS= read -r setting; do
            export "${setting?}"
        done < "$tmp/smb-settings"
        if [ -z "${NETVFS_INTEROP_SMB_PREFIX:-}" ]; then
            echo "the SMB interop servers did not start"
            exit 1
        fi
        started="$started $NETVFS_INTEROP_SMB_PREFIX"
        smb_work=$NETVFS_INTEROP_SMB_WORK
        ;;
    netvfs-webdav)
        [ -z "${NETVFS_INTEROP_WEBDAV_PREFIX:-}" ] || return 0
        echo "starting the WebDAV interop server for $1"
        NETVFS_WEBDAV_SERVERS_ONLY=1 "$root/tests/interop/webdav/run.sh" "$2" > "$tmp/webdav-servers"
        grep '^NETVFS_INTEROP_WEBDAV_' "$tmp/webdav-servers" > "$tmp/webdav-settings" || true
        while IFS= read -r setting; do
            export "${setting?}"
        done < "$tmp/webdav-settings"
        if [ -z "${NETVFS_INTEROP_WEBDAV_PREFIX:-}" ]; then
            echo "the WebDAV interop server did not start"
            exit 1
        fi
        started="$started $NETVFS_INTEROP_WEBDAV_PREFIX"
        webdav_work=$NETVFS_INTEROP_WEBDAV_WORK
        ;;
    esac
}

shards_for() {
    count=$((($1 + $2 - 1) / $2))
    [ "$count" -le "$3" ] || count=$3
    echo "shards=[$(seq -s , 0 $((count - 1)))]"
    echo "shard_count=$count"
}

case "$mode" in
packages)
    [ $# -eq 1 ] || usage
    cd "$root/rust"
    cargo metadata --no-deps --format-version 1 --locked > "$tmp/metadata"
    python3 -c 'import json, sys
names = sorted(p["name"] for p in json.load(open(sys.argv[1]))["packages"])
want = sys.argv[2]
if want != "all" and want not in names:
    sys.exit("rust-mutants: no crate " + want + " in the workspace")
print("packages=" + json.dumps(names if want == "all" else [want], separators=(",", ":")))' "$tmp/metadata" "$1"
    ;;
shards-for)
    [ $# -eq 3 ] || usage
    shards_for "$1" "$2" "$3"
    ;;
shards)
    [ $# -eq 3 ] || usage
    if ! changed_since "$1" >&2; then
        shards_for 0 "$2" "$3"
        exit 0
    fi
    cd "$root/rust"
    if listed=$(cargo mutants --list --in-diff "$tmp/diff" --workspace --all-features); then
        mutants=$(printf '%s' "$listed" | grep -c . || true)
    else
        echo "rust-mutants: mutants unlisted; using every shard" >&2
        mutants=$(($2 * $3))
    fi
    echo "$mutants mutants in the diff" >&2
    shards_for "$mutants" "$2" "$3"
    ;;
diff | crate)
    target=$1
    shard=
    [ $# -lt 2 ] || use_ffi_libs "$2"
    [ $# -lt 3 ] || shard=$3
    if [ "$mode" = diff ]; then
        changed_since "$target" || exit 0
        packages=$(sed -n 's|^+++ b/\(netvfs-[a-z-]*\)/.*|\1|p' "$tmp/diff" | sort -u)
    else
        packages=$target
    fi
    work=$tmp
    [ $# -lt 2 ] || work=$(cd "$2" && pwd)
    for package in $packages; do
        interop_servers "$package" "$work"
    done
    cd "$root/rust"
    if [ "$mode" = diff ]; then
        set -- --in-diff "$tmp/diff" --workspace
    else
        set -- --package "$target"
    fi
    [ -z "$shard" ] || set -- "$@" "--shard=$shard" --sharding=round-robin
    status=0
    cargo mutants --in-place "$@" --all-features \
        --test-tool nextest --no-shuffle --timeout-multiplier 3 || status=$?
    case "$status" in
        0 | 2 | 3) ;;
        *) exit "$status" ;;
    esac
    if [ -s mutants.out/missed.txt ]; then
        echo "missed mutants:"
        cat mutants.out/missed.txt
        exit 1
    fi
    ;;
interop)
    [ $# -ge 4 ] || usage
    package=$1
    scope=$2
    shard=$3
    shift 3
    command=$*
    set -- --package "$package"
    if [ "$scope" != all ]; then
        changed_since "$scope" || exit 0
        set -- "$@" --in-diff "$tmp/diff"
    fi
    cd "$root/rust"
    cargo mutants --list --json --diff "$@" --all-features \
        --shard="$shard" --sharding=round-robin > "$tmp/mutants.json"
    python3 "$root/tools/ci/rust-mutants-command.py" "$tmp/mutants.json" "$command"
    ;;
*)
    usage
    ;;
esac
