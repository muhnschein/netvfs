#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/../lib.sh"
image=netvfs-webdav-lighttpd:1.4.74
begin lighttpd
self_signed
shared_dirs "$work/dav" "$work/dav/conformance"
serve -v "$certs:/etc/netvfs:ro" -v "$work/dav:/srv/dav" -p 127.0.0.1::8443
port=$(port_of "$name" 8443)
url="davs://alice@127.0.0.1:$port/dav"
wait_for lighttpd 60 identified
echo "lighttpd: $(docker exec "$name" lighttpd -v | head -n 1)"

check "netvfs-cli round trip" round_trip "$work/dav"
conformance <<JSON
  { "name": "lighttpd", "provider": "webdav", "host": "127.0.0.1", "port": $port, "user": "alice",
    "options": { "base_path": "/dav", "host_key": "$pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "conformance", "hostPath": "$work/dav/conformance",
    "skip": {
      "statAndLstat": "lighttpd answers 403, not 404, for a path below a file",
      "namesLong": "lighttpd writes an upload to its name plus a suffix first: names over 248 bytes fail",
      "renameFolders": "lighttpd moves a file into a folder of the target's name on MOVE with Overwrite: F",
      "copy": "lighttpd copies a file into a folder of the target's name on COPY with Overwrite: F"
    } }
JSON
exit $status
