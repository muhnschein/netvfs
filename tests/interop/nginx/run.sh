#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/../lib.sh"
image=netvfs-webdav-nginx:1.24
begin nginx
self_signed
shared_dirs "$work/dav" "$work/dav/conformance"
serve -v "$certs:/etc/netvfs:ro" -v "$work/dav:/srv/dav" -p 127.0.0.1::443
port=$(port_of "$name" 443)
url="davs://alice@127.0.0.1:$port/dav"
wait_for nginx 60 identified
echo "nginx: $(docker exec "$name" nginx -v 2>&1)"

check "netvfs-cli round trip" round_trip "$work/dav"
conformance <<JSON
  { "name": "nginx", "provider": "webdav", "host": "127.0.0.1", "port": $port, "user": "alice",
    "options": { "base_path": "/dav", "host_key": "$pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "conformance", "hostPath": "$work/dav/conformance",
    "skip": {
      "entryFields": "nginx reports no ETags",
      "namesUtf8": "nginx leaves names that start with a dot out of folder listings",
      "namesLong": "nginx writes an upload to its name plus an 11-byte suffix first: names over 244 bytes fail",
      "renameFiles": "nginx makes missing parent folders on MOVE",
      "renameFolders": "nginx answers 409, not 412, when a file meets a folder",
      "copy": "nginx answers 409, not 412, when a file meets a folder"
    } }
JSON
exit $status
