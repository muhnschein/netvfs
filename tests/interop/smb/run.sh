#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

here=$(cd "$(dirname "$0")" && pwd)
build=$(cd "$1" && pwd)
shift
image=netvfs-smb-samba:ubuntu24.04
current_image=netvfs-smb-samba:current
current_base=${NETVFS_SMB_CURRENT_BASE:-mirror.gcr.io/library/ubuntu:26.04}
servers="strict default encoff smb2only smb300 aes256 ccmonly ccmdesired gmac guest conf fruit current"
reuse=0
[ -z "${NETVFS_INTEROP_SMB_PREFIX:-}" ] || reuse=1
keep=$reuse
[ "${NETVFS_SMB_SERVERS_ONLY:-0}" != 1 ] || keep=1

if [ "$reuse" = 1 ]; then
    prefix=$NETVFS_INTEROP_SMB_PREFIX
    work=${NETVFS_INTEROP_SMB_WORK:?}
    password=${NETVFS_INTEROP_SMB_PASSWORD:?}
else
    prefix="netvfs-smb-$$"
    work=$(mktemp -d)
    password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
fi

cleanup() {
    [ "$keep" = 0 ] || return 0
    ids=$(docker ps -aq --filter "name=^${prefix}-")
    [ -z "$ids" ] || docker rm -f $ids >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

samba() {
    name=$1
    img=$2
    variant=$3
    shift 3
    docker run -d --name "$prefix-$name" -e SMB_PASSWORD="$password" "$@" "$img" samba "$variant" >/dev/null
}

address() {
    server=$1
    docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$prefix-$server"
}

ready() {
    server=$1
    i=0
    until docker exec "$prefix-$server" smbclient //localhost/backup -A /etc/netvfs-auth -c ls >/dev/null 2>&1; do
        i=$((i + 1))
        if [ $i -ge 60 ]; then
            echo "Samba server $server did not come up:" >&2
            docker logs "$prefix-$server" >&2
            return 1
        fi
        sleep 0.5
    done
}

if [ "$reuse" = 0 ]; then
    docker build -q -t "$image" "$here/server" >/dev/null
    docker build -q --build-arg BASE="$current_base" -t "$current_image" "$here/server" >/dev/null
    mkdir -p "$work/conf-data" "$work/fruit-data"
    chmod 777 "$work/conf-data" "$work/fruit-data"
    samba strict "$image" strict --tmpfs /srv/smb/small:size=16m
    for s in default encoff smb2only smb300 aes256 ccmonly ccmdesired gmac guest; do
        samba "$s" "$image" "$s"
    done
    samba conf "$image" strict -e HOST_WRITABLE=1 -v "$work/conf-data:/srv/smb/backup"
    samba fruit "$image" fruit -e HOST_WRITABLE=1 -v "$work/fruit-data:/srv/smb/backup"
    samba current "$current_image" strict
    for s in $servers; do
        ready "$s"
    done

    encoff=$(address encoff)
    strict=$(address strict)
    conf=$(address conf)
    docker run -d --name "$prefix-proxy" "$image" proxy \
        "4450:pass:0:$encoff" "4451:flip:6:$encoff" "4452:flip:6:$strict" \
        "4453:stall:6:$strict" "4454:stall:2:$strict" "4455:drop:6:$strict" "4456:drop:2:$strict" \
        "4457:dialect:1:$strict" "4458:stall:6:$conf" "4459:flip:3:$strict" "4460:stall:5:$conf" >/dev/null
    i=0
    until docker logs "$prefix-proxy" 2>&1 | grep -q "proxies ready"; do
        i=$((i + 1))
        [ $i -lt 40 ] || { docker logs "$prefix-proxy" >&2; exit 1; }
        sleep 0.25
    done
fi
strict=$(address strict)
conf=$(address conf)
fruit=$(address fruit)
proxy=$(address proxy)
if [ "$reuse" = 1 ]; then
    for s in $servers; do
        docker exec "$prefix-$s" sh -c 'find /srv/smb/backup /srv/smb/small /srv/smb/media /srv/smb/hidden \
            /srv/smb/public -mindepth 1 -delete'
    done
fi

settings() {
    echo "NETVFS_INTEROP_SMB_PREFIX=$prefix"
    echo "NETVFS_INTEROP_SMB_WORK=$work"
    echo "NETVFS_INTEROP_SMB_PASSWORD=$password"
    for s in $servers proxy; do
        echo "NETVFS_INTEROP_SMB_$(echo "$s" | tr '[:lower:]' '[:upper:]')=$(address "$s")"
    done
}
if [ "${NETVFS_SMB_SERVERS_ONLY:-0}" = 1 ]; then
    settings
    exit 0
fi

echo "Samba: $(docker exec "$prefix-strict" smbd --version), current: $(docker exec "$prefix-current" smbd --version)"

export UBSAN_OPTIONS="${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}print_stacktrace=1:halt_on_error=1"
export NETVFS_BACKEND_PATH="$build/lib/netvfs/backends"
export NETVFS_RS_LIB="$build/lib/netvfs/libnetvfs-rs.so"
export NETVFS_SMB_PREFIX="$prefix"
export NETVFS_SMB_PASSWORD="$password"
for setting in $(settings); do
    export "${setting?}"
done
cli() {
    NETVFS_SECRET="$password" "$build/bin/netvfs-cli" --provider smb --host "$strict" --user backup \
        --option share=backup "$@"
}

cli_expect() {
    want=$1
    shift
    expect_code "$want" env NETVFS_SECRET="$password" "$build/bin/netvfs-cli" --provider smb --host "$strict" \
        --user backup --option share=backup "$@"
}

expect_code() {
    want=$1
    shift
    set +e
    "$@" >/dev/null 2>&1
    got=$?
    set -e
    if [ "$got" -ne "$want" ]; then
        echo "expected exit code $want, got $got: $*" >&2
        return 1
    fi
}

cli_round_trip() {
    rm -rf "$work/cpsrc" "$work/cpdst"
    cli verify "CLI run" >/dev/null
    cli put "$work/cli.bin" "CLI run/cli.bin"
    cli ls "CLI run" | grep -q " 3000000 cli.bin$"
    cli ls -l "CLI run" | grep -Eq "^-[-rwx?]+ [^ ]+ [^ ]+ 3000000 [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z [-A-Z]+ cli.bin$"
    cli stat --json "CLI run/cli.bin" | grep -q '"size": 3000000'
    cli get "CLI run/cli.bin" "$work/cli.out"
    cmp -s "$work/cli.bin" "$work/cli.out"
    [ "$(docker exec "$prefix-strict" sha256sum "/srv/smb/backup/CLI run/cli.bin" | cut -d' ' -f1)" \
      = "$(sha256sum "$work/cli.bin" | cut -d' ' -f1)" ]
    cli cat --offset 1000 --length 500 "CLI run/cli.bin" > "$work/cli.range"
    tail -c +1001 "$work/cli.bin" | head -c 500 | cmp - "$work/cli.range"
    caps=$(cli caps | sed -n 's/^capabilities: //p')
    case " $caps " in *" WindowsNames "*) ;; *) echo "SMB does not report WindowsNames" >&2; return 1 ;; esac
    cli caps --json | grep -q '"capabilities"'
    cli df "CLI run" | grep -q '^[0-9][0-9]*$'
    cli mkdir -p "CLI run/tree/inner"
    cli mkdir "CLI run/tree"
    cli_expect 20 mkdir --exclusive "CLI run/tree"
    cli touch "CLI run/empty"
    cli stat "CLI run/empty" | grep -Eq "^-[-rwx?]+ .* 0 "
    cli put "$work/cli.bin" "CLI run/other.bin"
    cli_expect 20 mv "CLI run/other.bin" "CLI run/cli.bin"
    cli mv --replace "CLI run/other.bin" "CLI run/cli.bin"
    cli put "$work/cli.bin" "CLI run/tree/inner/f"
    mkdir -p "$work/cpsrc/sub"
    cp "$work/cli.bin" "$work/cpsrc/sub/f"
    NETVFS_SECRET="$password" "$build/bin/netvfs-cli" --url "file://$work/cpsrc" cp -r \
        --to-url "smb://backup@$strict/backup/CLI%20run" sub tree2
    cli ls "CLI run/tree2" | grep -q " f$"
    cli get "CLI run/tree2/f" "$work/cli.out"
    cmp -s "$work/cli.bin" "$work/cli.out"
    expect_code 20 env NETVFS_SECRET="$password" "$build/bin/netvfs-cli" --url "file://$work/cpsrc" cp -r \
        --to-url "smb://backup@$strict/backup/CLI%20run" sub tree2
    mkdir -p "$work/cpdst"
    NETVFS_SECRET="$password" "$build/bin/netvfs-cli" --url "smb://backup@$strict/backup/CLI%20run" cp -r \
        --to-url "file://$work/cpdst" tree2 back
    cmp -s "$work/cli.bin" "$work/cpdst/back/f"
    cli_expect 27 rm "CLI run/tree"
    cli_expect 28 rmdir "CLI run/tree/inner"
    cli rm -r "CLI run/tree"
    cli rm -r "CLI run/tree2"
    cli rm "CLI run/empty"
    NETVFS_SECRET="$password" "$build/bin/netvfs-cli" --url "smb://backup@$strict/backup/CLI%20run" ls "" | grep -q "cli.bin$"
    cli --profile signed ls "CLI run" | grep -q "cli.bin$"
    expect_code 17 "$build/bin/netvfs-cli" --url "smb://backup:pw@$strict/backup" ls ""
    cli rm "CLI run/cli.bin"
    for s in strict current; do
        case $s in strict) want=28 ;; *) want=0 ;; esac
        docker exec "$prefix-$s" sh -c 'cd /srv/smb/backup && mkdir -p links/music links/site \
            && echo song > links/music/a.ogg && ln -s ../music links/site/media && ln -s ../music links/site/again \
            && ln -s ../.. links/site/all && chown -hR backup links'
        expect_code "$want" env NETVFS_SECRET="$password" "$build/bin/netvfs-cli" --provider smb \
            --host "$(address "$s")" --user backup --option share=backup rm -r links/site
        docker exec "$prefix-$s" sh -c 'grep -qx song /srv/smb/backup/links/music/a.ogg && rm -r /srv/smb/backup/links'
    done
    NETVFS_SECRET="$password" "$build/bin/netvfs-cli" --provider smb --host "$strict" --user backup shares \
        > "$work/cli.shares"
    grep -qx backup "$work/cli.shares"
    grep -qx media "$work/cli.shares"
    if grep -qx 'hidden\$' "$work/cli.shares"; then echo "admin share listed" >&2; return 1; fi
}

status=0
if [ "${NETVFS_SMB_CONFORMANCE_ONLY:-0}" != 1 ]; then
    "$build/tests/interop/smb/tst_interop_smb" "$@" || status=1
    [ $# -eq 0 ] || exit $status
    if [ "${NETVFS_SMB_RUST:-1}" != 0 ]; then
        for suite in samba faults; do
            if (cd "$here/../../../rust" && cargo test --locked -q -p netvfs-smb --test "$suite"); then
                echo "PASS   : rust/netvfs-smb/tests/$suite.rs"
            else
                echo "FAIL!  : rust/netvfs-smb/tests/$suite.rs"
                status=1
            fi
        done
    fi
    head -c 3000000 /dev/urandom > "$work/cli.bin"
    set +e
    (set -e; cli_round_trip)
    cli_status=$?
    set -e
    if [ $cli_status -eq 0 ]; then
        echo "PASS   : netvfs-cli round trip"
    else
        echo "FAIL!  : netvfs-cli round trip"
        status=1
    fi
fi

mkdir -p "$work/conf-data/conformance" "$work/conf-data/conformance-server" "$work/fruit-data/conformance"
chmod 777 "$work/conf-data/conformance" "$work/conf-data/conformance-server" "$work/fruit-data/conformance"
cat > "$work/conformance.json" <<JSON
{ "targets": [
  { "name": "smb-share", "provider": "smb", "host": "$conf", "user": "backup",
    "options": { "share": "backup", "security_profile": "strict" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "conformance", "hostPath": "$work/conf-data/conformance",
    "stallProxy": { "host": "$proxy", "port": 4458 },
    "restart": "docker exec $prefix-conf pkill -KILL -f 'smbd: client'" },
  { "name": "smb-server", "provider": "smb", "host": "$conf", "user": "backup",
    "options": { "shares": "backup", "security_profile": "strict" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "/backup/conformance-server", "hostPath": "$work/conf-data/conformance-server",
    "stallProxy": { "host": "$proxy", "port": 4460 },
    "restart": "docker exec $prefix-conf pkill -KILL -f 'smbd: client'" },
  { "name": "smb-fruit", "provider": "smb", "host": "$fruit", "user": "backup",
    "options": { "share": "backup", "security_profile": "strict" },
    "secretEnv": "NETVFS_CONFORMANCE_SECRET",
    "baseDir": "conformance", "hostPath": "$work/fruit-data/conformance",
    "restart": "docker exec $prefix-fruit pkill -KILL -f 'smbd: client'" }
] }
JSON
(umask 000 && NETVFS_CONFORMANCE_SECRET="$password" NETVFS_CONFORMANCE_CONFIG="$work/conformance.json" \
    "$build/tests/conformance/tst_conformance") || status=1
exit $status
