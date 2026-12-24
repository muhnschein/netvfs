#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
here=$(cd "$(dirname "$0")" && pwd)
build=$1
logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT
jobs=${NETVFS_INTEROP_JOBS:-$(($(getconf _NPROCESSORS_ONLN) * 2))}
case $jobs in
    ''|*[!0-9]*|0*|?????*) echo "NETVFS_INTEROP_JOBS must be a number from 1 to 9999: $jobs" >&2; exit 2 ;;
esac
longest_first="nextcloud ocis sftp smb webdav ftps bridge"

suites() {
    for name in $longest_first; do
        [ ! -f "$here/$name/run.sh" ] || echo "$name"
    done
    for suite in "$here"/*/run.sh; do
        [ -f "$suite" ] || continue
        name=$(basename "$(dirname "$suite")")
        case " $longest_first " in *" $name "*) ;; *) echo "$name" ;; esac
    done
}

stamped() {
    python3 -u -c '
import sys, time
for line in sys.stdin.buffer:
    sys.stdout.buffer.write(time.strftime("%H:%M:%S ").encode() + line)
    sys.stdout.flush()'
}

mkfifo "$logs/free"
exec 3<>"$logs/free"
i=0
while [ "$i" -lt "$jobs" ]; do
    echo free >&3
    i=$((i + 1))
done
for name in $(suites); do
    case " ${NETVFS_INTEROP_SKIP:-} " in
        *" $name "*) echo "== interop: $name SKIPPED (NETVFS_INTEROP_SKIP)"; continue ;;
    esac
    read -r _ <&3
    (
        (sh "$here/$name/run.sh" "$build" 3>&- || echo failed >"$logs/$name.failed") 2>&1 | stamped >"$logs/$name.log"
        echo free >&3
    ) &
done
wait
status=0
for log in "$logs"/*.log; do
    name=$(basename "$log" .log)
    echo "== interop: $name"
    cat "$log"
    if [ -e "$logs/$name.failed" ]; then
        echo "== interop: $name FAILED"
        status=1
    fi
done
exit $status
