#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/../lib.sh"
image=netvfs-sftp-chroot:9.6
begin sftp-chroot
shared_dirs "$work/data" "$work/data/conformance"
serve -v "$work/data:/srv/chroot/data" -p 127.0.0.1::22
port=$(port_of "$name" 22)
url="sftp://alice@127.0.0.1:$port/data"
wait_for "OpenSSH chroot" 60 identified
echo "OpenSSH chroot: $(docker exec "$name" dpkg-query -W -f '${Version}' openssh-server)"

check "netvfs-cli round trip" round_trip "$work/data"
conformance <<JSON
  { "name": "sftp-chroot", "provider": "sftp", "host": "127.0.0.1", "port": $port, "user": "alice",
    "options": { "host_key": "$pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "/data/conformance", "hostPath": "$work/data/conformance" }
JSON
exit $status
