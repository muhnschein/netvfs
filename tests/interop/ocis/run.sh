#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/../lib.sh"
image=mirror.gcr.io/owncloud/ocis:8.2.4
begin ocis
docker run -d --name "$name" --entrypoint sh -e ADMIN_PASSWORD="$password" -e OCIS_URL=https://localhost:9200 \
    -e OCIS_INSECURE=true -e PROXY_ENABLE_BASIC_AUTH=true -e OCIS_LOG_LEVEL=error -e POSTPROCESSING_DELAY=1s -p 127.0.0.1::9200 "$image" \
    -c 'ocis init --insecure true --admin-password "$ADMIN_PASSWORD" >/dev/null && exec ocis server' >/dev/null
port=$(port_of "$name" 9200)
base=/remote.php/dav/files/admin
url="davs://admin@127.0.0.1:$port$base"
wait_for oCIS 240 curl -sfk -u "admin:$password" -X PROPFIND -H 'Depth: 0' "https://127.0.0.1:$port$base/"
identified
echo "oCIS: $(docker exec "$name" ocis version 2>/dev/null | sed -n 's/^Version: //p')"

check "netvfs-cli round trip" round_trip ""
conformance <<JSON
  { "name": "ocis", "provider": "webdav", "host": "127.0.0.1", "port": $port, "user": "admin",
    "options": { "base_path": "$base", "host_key": "$pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "conformance", "listCount": 300,
    "skip": {
      "unsupportedWithoutSideEffects": "a listing shows a file oCIS is still processing without size until it is done, so the before and after listings differ"
    } }
JSON
exit $status
