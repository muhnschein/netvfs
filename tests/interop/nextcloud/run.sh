#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
. "$here/../lib.sh"
versions=${NETVFS_NEXTCLOUD_VERSIONS:-"33.0.12 35.0.4"}
begin nextcloud
containers=""
for version in $versions; do
    containers="$containers $name-${version%%.*}"
done
self_signed

occ() {
    docker exec -u www-data "$name" php occ "$@"
}

start() {
    image=netvfs-nextcloud:$version
    docker build -q --build-arg VERSION="$version" -t "$image" "$here/server" >/dev/null
    docker run -d --name "$name" -e SQLITE_DATABASE=nextcloud -e NEXTCLOUD_ADMIN_USER=alice \
        -e NEXTCLOUD_ADMIN_PASSWORD="$password" -e NEXTCLOUD_TRUSTED_DOMAINS="127.0.0.1 localhost" \
        -v "$certs:/etc/netvfs:ro" -p 127.0.0.1::443 "$image" >/dev/null
    port=$(port_of "$name" 443)
    wait_for "Nextcloud $version" 360 installed
    echo "Nextcloud: $(status_of | sed 's/.*"versionstring":"\([^"]*\)".*/\1/')"
    for user in bob carol; do
        docker exec -e OC_PASS="$password" -u www-data "$name" php occ user:add --password-from-env "$user" \
            >/dev/null
    done
    occ user:setting carol files quota "1 MB"
    dav="https://127.0.0.1:$port/remote.php/dav/files/alice"
    alice_curl -X MKCOL "$dav/read-only" >/dev/null
    printf 'shared with bob\n' | alice_curl -X PUT --data-binary @- "$dav/read-only/inside.txt" >/dev/null
    alice_curl -H 'OCS-APIRequest: true' -X POST -d path=/read-only -d shareType=0 -d shareWith=bob \
        -d permissions=1 "https://127.0.0.1:$port/ocs/v2.php/apps/files_sharing/api/v1/shares" >/dev/null
    app_password=$(docker exec -e OC_PASS="$password" -u www-data "$name" php occ user:auth-tokens:add \
        --password-from-env alice | tail -n 1)
    case "$app_password" in
        *[!A-Za-z0-9]* | "") echo "no app password for alice: $app_password" >&2; return 1 ;;
    esac
}

alice_curl() {
    curl -sfk --noproxy 127.0.0.1 -u "alice:$password" "$@"
}

installed() {
    status_of | grep -q '"installed":true'
}

status_of() {
    curl -sfk --noproxy 127.0.0.1 "https://127.0.0.1:$port/status.php" 2>/dev/null
}

cli_capabilities() {
    caps=$(remote caps)
    echo "$caps" | grep -q DeepETags
    echo "$caps" | grep -q Search
}

cli_put_round_trip() {
    printf 'uploaded through a temporary name\n' >"$work/put.txt"
    remote put "$work/put.txt" /put.txt
    remote get /put.txt "$work/got.txt"
    cmp "$work/put.txt" "$work/got.txt"
}

nextcloud_tests() {
    cd "$here/../../../rust"
    NETVFS_INTEROP_NEXTCLOUD_PORT="$port" \
        NETVFS_INTEROP_NEXTCLOUD_PASSWORD="$password" \
        NETVFS_INTEROP_NEXTCLOUD_APP_PASSWORD="$app_password" cargo test --locked -q -p netvfs-webdav --test nextcloud -- --test-threads 1
}

suite() {
    version=$1
    name=$name-${version%%.*}
    containers=$name
    work=$work/$version
    mkdir "$work"
    password=$(new_password)
    start || return 1
    url="davs://alice@127.0.0.1:$port/remote.php/dav/files/alice"
    identified
    check "Nextcloud $version: rust/netvfs-webdav/tests/nextcloud.rs" nextcloud_tests
    check "Nextcloud $version: netvfs-cli reports DeepETags and Search" cli_capabilities
    check "Nextcloud $version: netvfs-cli put and get round-trip a file" cli_put_round_trip
    export QTEST_FUNCTION_TIMEOUT=1800000
    conformance <<JSON
  { "name": "nextcloud-$version", "provider": "webdav", "host": "127.0.0.1", "port": $port, "user": "alice",
    "options": { "base_path": "/remote.php/dav/files/alice", "host_key": "$pin" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "conformance", "listCount": 150,
    "skip": {
      "namesNormalization": "Nextcloud stores every name as NFC: NFD and NFC are one name",
      "namesNonUtf8": "Nextcloud reads a name that is not UTF-8 as Latin-1 and stores that",
      "namesLong": "Nextcloud allows at most 250 bytes per name"
    } }
JSON
    docker rm -fv "$name" >/dev/null 2>&1 || true
    return $status
}

for version in $versions; do
    ((suite "$version") >"$work/$version.log" 2>&1 || touch "$work/$version.failed") &
done
wait
for version in $versions; do
    cat "$work/$version.log"
    [ ! -e "$work/$version.failed" ] || status=1
done
exit $status
