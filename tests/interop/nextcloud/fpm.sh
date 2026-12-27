#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/../lib.sh"
version=${NETVFS_NEXTCLOUD_FPM_VERSION:-35.0.4}
begin nextcloud-fpm
fpm=$name
web="$name-httpd"
containers="$web $fpm"
self_signed
docker run -d --name "$fpm" -e SQLITE_DATABASE=nextcloud -e NEXTCLOUD_ADMIN_USER=alice \
    -e NEXTCLOUD_ADMIN_PASSWORD="$password" -e NEXTCLOUD_TRUSTED_DOMAINS="127.0.0.1 localhost" \
    -p 127.0.0.1::443 "mirror.gcr.io/library/nextcloud:$version-fpm" >/dev/null
docker run -d --name "$web" --network "container:$fpm" --volumes-from "$fpm" -v "$certs:/etc/netvfs:ro" \
    -v "$here/fpm/httpd.conf:/usr/local/apache2/conf/httpd.conf:ro" mirror.gcr.io/library/httpd:2.4 >/dev/null
port=$(port_of "$fpm" 443)

curl_nc() {
    curl -sfk --noproxy 127.0.0.1 "$@"
}

installed() {
    curl_nc "https://127.0.0.1:$port/status.php" | grep -q '"installed":true'
}
wait_for "Nextcloud $version behind php-fpm" 360 installed
echo "Nextcloud $version, Apache $(docker exec "$web" httpd -v | sed -n 's/^Server version: Apache\///p'), php-fpm"

dav="https://127.0.0.1:$port/remote.php/dav/files/alice"

server_drops_chunked_bodies() {
    printf 'chunked\n' | curl_nc -u "alice:$password" -H 'Transfer-Encoding: chunked' -T - "$dav/chunked.txt" >/dev/null
    [ "$(curl_nc -u "alice:$password" "$dav/chunked.txt" | wc -c)" -eq 0 ]
}

cli_put_round_trip() {
    url="davs://alice@127.0.0.1:$port/remote.php/dav/files/alice"
    identified
    head -c 3000000 /dev/urandom >"$work/put.bin"
    remote put "$work/put.bin" /put.bin
    remote get /put.bin "$work/got.bin"
    cmp "$work/put.bin" "$work/got.bin"
}

check "Nextcloud $version behind php-fpm: the server stores an empty file for a chunked upload" \
    server_drops_chunked_bodies
check "Nextcloud $version behind php-fpm: netvfs-cli put and get round-trip a file" cli_put_round_trip
[ $status -eq 0 ] || docker logs "$web" 2>&1 | tail -n 20
exit $status
