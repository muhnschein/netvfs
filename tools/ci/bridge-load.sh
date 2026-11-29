#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
build=$(cd "$1" && pwd)
root=$(cd "$(dirname "$0")/../.." && pwd)
if [ -z "${DBUS_SESSION_BUS_ADDRESS:-}" ]; then
    echo "bridge-load.sh needs a session bus with signond: dbus-run-session -- $0 $1" >&2
    exit 2
fi
tmp=$(mktemp -d)
prefixes=""
works=""
finish() {
    for prefix in $prefixes; do
        ids=$(docker ps -aq --filter "name=^$prefix")
        [ -z "$ids" ] || docker rm -f $ids >/dev/null 2>&1 || true
    done
    for work in $works; do
        rm -rf "$work" 2>/dev/null || true
    done
    rm -rf "$tmp"
}
trap finish EXIT
trap 'exit 1' INT TERM

setting() {
    sed -n "s/^$1=//p" "$2" | tail -n 1
}

cli() {
    NETVFS_BACKEND_PATH="$build/lib/netvfs/backends" NETVFS_RS_LIB="$build/lib/netvfs/libnetvfs-rs.so" \
        "$build/bin/netvfs-cli" "$@"
}

pin() {
    line=$(cli "$@" identify | sed -n 2p)
    [ "$line" != none ] || line=""
    echo "$line"
}

sso=com.google.code.AccountsSSO.SingleSignOn
store_secret() {
    path=$(gdbus call --session --dest "$sso" --object-path /com/google/code/AccountsSSO/SingleSignOn \
        --method "$sso.AuthService.registerNewIdentity" "" | sed -n "s/^(objectpath '\(.*\)',)$/\1/p")
    [ -n "$path" ] || { echo "signond gave no identity" >&2; exit 1; }
    gdbus call --session --dest "$sso" --object-path "$path" --method "$sso.Identity.store" \
        "{'UserName': <'$1'>, 'Secret': <'$2'>, 'StoreSecret': <true>, 'Caption': <'netvfs bridge load'>,
          'AuthMethods': <{'password': ['password']}>, 'ACL': <[('*', '*')]>}" | sed -n 's/^(uint32 \([0-9]*\),)$/\1/p'
}

accounts=$tmp/accounts
: > "$accounts"
account() {
    id=$1 provider=$2 host=$3 port=$4 user=$5 dir=$6 secret=$7 host_key=$8
    shift 8
    credentials=$(store_secret "$user" "$secret")
    [ -n "$credentials" ] || { echo "signond stored no secret for $provider" >&2; exit 1; }
    printf 'account\t%s\t%s\t%s load\t%s\t%s\t%s\t%s\t\n' "$id" "$provider" "$provider" "$host" "$port" "$user" "$dir" \
        >> "$accounts"
    printf 'credentials\t%s\t%s\n' "$id" "$credentials" >> "$accounts"
    [ -z "$host_key" ] || printf 'option\t%s\thost_key\ts\t%s\n' "$id" "$host_key" >> "$accounts"
    for option in "$@"; do
        printf 'option\t%s\t%s\ts\t%s\n' "$id" "${option%%=*}" "${option#*=}" >> "$accounts"
    done
}

echo "starting the SFTP interop servers"
config=$(NETVFS_SFTP_SERVERS_ONLY=1 "$root/tests/interop/sftp/run.sh" "$build" | sed -n 's/^NETVFS_SFTP_INTEROP_CONFIG=//p')
[ -n "$config" ] || { echo "the SFTP interop servers did not start" >&2; exit 1; }
json() {
    python3 -c 'import json, sys
value = json.load(open(sys.argv[1]))
for key in sys.argv[2].split("."):
    value = value[key]
print(value)' "$config" "$1"
}
sftp_container=$(json servers.o103.container)
prefixes="$prefixes ${sftp_container%-o103}"
sftp_port=$(json servers.o103.ports.default)
sftp_password=$(json password)
account 1 sftp 127.0.0.1 "$sftp_port" alice /srv/conformance "$sftp_password" \
    "$(pin --provider sftp --host 127.0.0.1 --port "$sftp_port" --user alice)"

echo "starting the SMB interop servers"
NETVFS_SMB_SERVERS_ONLY=1 "$root/tests/interop/smb/run.sh" "$build" > "$tmp/smb"
prefixes="$prefixes $(setting NETVFS_INTEROP_SMB_PREFIX "$tmp/smb")"
works="$works $(setting NETVFS_INTEROP_SMB_WORK "$tmp/smb")"
account 2 smb "$(setting NETVFS_INTEROP_SMB_CURRENT "$tmp/smb")" 445 backup / \
    "$(setting NETVFS_INTEROP_SMB_PASSWORD "$tmp/smb")" "" share=backup

echo "starting the WebDAV interop server"
NETVFS_WEBDAV_SERVERS_ONLY=1 "$root/tests/interop/webdav/run.sh" "$build" > "$tmp/webdav"
prefixes="$prefixes $(setting NETVFS_INTEROP_WEBDAV_PREFIX "$tmp/webdav")"
works="$works $(setting NETVFS_INTEROP_WEBDAV_WORK "$tmp/webdav")"
dav_port=$(setting NETVFS_INTEROP_WEBDAV_SELF "$tmp/webdav")
account 3 webdav 127.0.0.1 "$dav_port" alice / "$(setting NETVFS_INTEROP_WEBDAV_PASSWORD "$tmp/webdav")" \
    "$(pin --provider webdav --host 127.0.0.1 --port "$dav_port" --user alice --option base_path=/dav)" base_path=/dav

echo "starting the FTPS interop server"
NETVFS_FTPS_SERVERS_ONLY=1 "$root/tests/interop/ftps/run.sh" "$build" > "$tmp/ftps"
prefixes="$prefixes $(setting NETVFS_INTEROP_FTPS_PREFIX "$tmp/ftps")"
works="$works $(setting NETVFS_INTEROP_FTPS_WORK "$tmp/ftps")"
ftps_port=$(setting NETVFS_INTEROP_FTPS_PORT "$tmp/ftps")
account 4 ftps 127.0.0.1 "$ftps_port" alice / "$(setting NETVFS_INTEROP_FTPS_PASSWORD "$tmp/ftps")" \
    "$(pin --provider ftps --host 127.0.0.1 --port "$ftps_port" --user alice)"

cd "$root/rust"
NETVFS_BRIDGE_LOAD_ACCOUNTS=$accounts QT_QPA_PLATFORM=offscreen \
    NETVFS_BRIDGE_FFI="$build/lib/netvfs/libnetvfs-bridge-ffi.so" \
    NETVFS_BACKEND_PATH="$build/lib/netvfs/backends:$build/lib/netvfs/test-backends" \
    NETVFS_RS_LIB="$build/rust-target/rs-test/libnetvfs_rs.so" \
    cargo nextest run --locked -p netvfs-bridge --features testing,test-bins --profile ci --test load --no-capture
