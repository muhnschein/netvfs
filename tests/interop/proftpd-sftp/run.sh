#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/../lib.sh"
image=netvfs-sftp-proftpd:1.3.8
begin proftpd-sftp
shared_dirs "$work/data" "$work/data/conformance"
serve -v "$work/data:/srv/data" -p 127.0.0.1::2222
port=$(port_of "$name" 2222)
url="sftp://alice@127.0.0.1:$port"
wait_for "ProFTPD mod_sftp" 60 identified
echo "ProFTPD mod_sftp: $(docker exec "$name" proftpd -v)"

check "netvfs-cli round trip" round_trip "$work/data"
conformance <<JSON
  { "name": "proftpd-sftp", "provider": "sftp", "host": "127.0.0.1", "port": $port, "user": "alice",
    "options": { "host_key": "$pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "/conformance", "hostPath": "$work/data/conformance",
    "skip": {
      "statAndLstat": "ProFTPD answers SSH_FX_FAILURE, not no such file, for a path below a file",
      "symlinks": "ProFTPD answers SSH_FXP_READLINK with the absolute path, not the target as stored",
      "symlinkFolder": "ProFTPD answers SSH_FXP_READLINK with the absolute path, not the target as stored",
      "symlinkDangling": "ProFTPD answers SSH_FXP_READLINK with the absolute path, not the target as stored"
    } }
JSON
exit $status
