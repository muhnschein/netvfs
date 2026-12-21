#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
if [ $# -lt 2 ]; then
    echo "Usage: memory-cap.sh <most memory, as systemd MemoryMax> <command> [<argument>...]" >&2
    exit 2
fi
most=$1
shift
exec sudo --preserve-env systemd-run --scope --quiet --collect \
    --property "MemoryMax=$most" --property MemorySwapMax=0 --property OOMPolicy=continue \
    setpriv --reuid "$(id -u)" --regid "$(id -g)" --init-groups \
    env "PATH=$PATH" "HOME=$HOME" "$@"
