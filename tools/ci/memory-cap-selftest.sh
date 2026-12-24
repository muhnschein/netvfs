#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -u

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
script="$root/tools/ci/memory-cap.sh"

status=0
cases=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

check() {
    local why=$1
    shift
    cases=$((cases + 1))
    if "$@"; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why" >&2
        status=1
    fi
    return 0
}

usage_for() {
    local got code
    got=$(sh "$script" "$@" 2>&1 > /dev/null)
    code=$?
    [[ $code -eq 2 && "$got" == "Usage: memory-cap.sh <most memory, as systemd MemoryMax> <command> [<argument>...]" ]]
}
check "no arguments print the usage" usage_for
check "a cap without a command prints the usage" usage_for 1G

if [[ ! -d /run/systemd/system ]] || ! command -v systemd-run >/dev/null 2>&1 || ! sudo -n true 2>/dev/null; then
    if [[ -n "${CI:-}" ]]; then
        echo "selftest: FAIL no systemd or no sudo without a password" >&2
        exit 1
    fi
    echo "selftest: SKIP no systemd or no sudo without a password; $cases cases ran"
    exit "$status"
fi

cat > "$work/fill" << 'EOF_FILL'
#!/usr/bin/env python3
import sys
held = b"x" * (int(sys.argv[1]) << 20)
print("filled", len(held) >> 20)
EOF_FILL
cat > "$work/seen" << 'EOF_SEEN'
#!/bin/sh
id -u
id -g
id -G | tr ' ' '\n' | sort -n
prlimit --core --raw --noheadings --output SOFT,HARD
printf '%s\n' "$PATH" "$HOME" "$PWD" "${NETVFS_CAP_SELFTEST:-}"
EOF_SEEN
chmod +x "$work/fill" "$work/seen"

cd "$work" || exit 1
outside=$(NETVFS_CAP_SELFTEST="kept value" ./seen)
inside=$(NETVFS_CAP_SELFTEST="kept value" sh "$script" 1G ./seen)
check "the command keeps user, groups, core limit, PATH, HOME, folder and environment" test "$outside" = "$inside"

sh "$script" 1G sh -c 'exit 7' >/dev/null 2>&1
check "the command's exit status comes back" test $? -eq 7

got=$(sh "$script" 1G ./fill 300 2>&1)
check "300 MiB fit under a cap of 1G" test "$got" = "filled 300"

got=$(sh "$script" 100M sh -c './fill 300; echo "ended $?"; sleep 3; echo "still running"' 2>&1)
check "300 MiB under a cap of 100M are killed" grep -qx "ended 137" <<<"$got"
check "nothing gets filled past the cap" test "$got" = "${got/filled/}"
check "the rest of the command runs on after the kill" grep -qx "still running" <<<"$got"

echo "selftest: $cases cases"
exit "$status"
