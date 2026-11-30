#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
build=$(cd "$1" && pwd)
version=${NETVFS_NEXTCLOUD_FPM_VERSION:-35.0.3}
work=$(mktemp -d)
fpm="netvfs-nextcloud-fpm-$$"
web="netvfs-nextcloud-httpd-$$"

cleanup() {
    docker rm -fv "$web" "$fpm" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

certs=$work/certs
mkdir -p "$certs"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$certs/self.key" \
    -out "$certs/self.crt" -days 2 -subj "/CN=localhost" -addext subjectAltName=DNS:localhost 2>/dev/null
chmod 644 "$certs"/*
password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')

docker run -d --name "$fpm" -e SQLITE_DATABASE=nextcloud -e NEXTCLOUD_ADMIN_USER=alice \
    -e NEXTCLOUD_ADMIN_PASSWORD="$password" -e NEXTCLOUD_TRUSTED_DOMAINS="127.0.0.1 localhost" \
    -p 127.0.0.1::443 "mirror.gcr.io/library/nextcloud:$version-fpm" >/dev/null
docker run -d --name "$web" --network "container:$fpm" --volumes-from "$fpm" -v "$certs:/etc/netvfs:ro" \
    -v "$here/fpm/httpd.conf:/usr/local/apache2/conf/httpd.conf:ro" mirror.gcr.io/library/httpd:2.4 >/dev/null
port=$(docker port "$fpm" 443/tcp | head -n 1 | sed 's/.*://')

curl_nc() {
    curl -sfk --noproxy 127.0.0.1 "$@"
}

i=0
until curl_nc "https://127.0.0.1:$port/status.php" 2>/dev/null | grep -q '"installed":true'; do
    i=$((i + 1))
    if [ $i -ge 360 ]; then
        echo "Nextcloud $version behind php-fpm did not come up:" >&2
        docker logs "$fpm" >&2
        docker logs "$web" >&2
        exit 1
    fi
    sleep 0.5
done
echo "Nextcloud $version, Apache $(docker exec "$web" httpd -v | sed -n 's/^Server version: Apache\///p'), php-fpm"

check() {
    label=$1
    shift
    set +e
    (set -e; "$@")
    result=$?
    set -e
    if [ $result -eq 0 ]; then
        echo "PASS   : $label"
    else
        echo "FAIL!  : $label"
        docker logs "$web" 2>&1 | tail -n 20
        status=1
    fi
}

dav="https://127.0.0.1:$port/remote.php/dav/files/alice"

server_drops_chunked_bodies() {
    printf 'chunked\n' | curl_nc -u "alice:$password" -H 'Transfer-Encoding: chunked' -T - "$dav/chunked.txt" >/dev/null
    [ "$(curl_nc -u "alice:$password" "$dav/chunked.txt" | wc -c)" -eq 0 ]
}

cli_put_round_trip() {
    cli="$build/bin/netvfs-cli"
    url="davs://alice@127.0.0.1:$port/remote.php/dav/files/alice"
    pin=$("$cli" --url "$url" identify | sed -n 2p)
    head -c 3000000 /dev/urandom >"$work/put.bin"
    NETVFS_SECRET="$password" "$cli" --url "$url" --host-key "$pin" put "$work/put.bin" /put.bin
    NETVFS_SECRET="$password" "$cli" --url "$url" --host-key "$pin" get /put.bin "$work/got.bin"
    cmp "$work/put.bin" "$work/got.bin"
}

export NETVFS_BACKEND_PATH="$build/lib/netvfs/backends"
export NETVFS_RS_LIB="$build/lib/netvfs/libnetvfs-rs.so"
status=0
check "Nextcloud $version behind php-fpm: the server stores an empty file for a chunked upload" \
    server_drops_chunked_bodies
check "Nextcloud $version behind php-fpm: netvfs-cli put and get round-trip a file" cli_put_round_trip
exit $status
