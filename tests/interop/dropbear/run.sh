#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/../lib.sh"
image=netvfs-sftp-dropbear:2022.83
begin dropbear
shared_dirs "$work/data" "$work/data/conformance"
serve -v "$work/data:/srv/data" -p 127.0.0.1::2222
port=$(port_of "$name" 2222)
url="sftp://alice@127.0.0.1:$port/srv/data"
wait_for "Dropbear" 60 identified
echo "Dropbear: $(docker exec "$name" dpkg-query -W -f '${Version}' dropbear-bin)"

check "netvfs-cli round trip" round_trip "$work/data"
conformance <<JSON
  { "name": "dropbear", "provider": "sftp", "host": "127.0.0.1", "port": $port, "user": "alice",
    "options": { "host_key": "$pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "/srv/data/conformance", "hostPath": "$work/data/conformance" }
JSON
exit $status
