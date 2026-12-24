# SPDX-License-Identifier: LGPL-2.1-or-later
build=$(cd "$1" && pwd)
cli="$build/bin/netvfs-cli"
status=0
keep=0
containers=""
export UBSAN_OPTIONS="${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}print_stacktrace=1:halt_on_error=1"
export NETVFS_BACKEND_PATH="$build/lib/netvfs/backends"
export NETVFS_RS_LIB="$build/lib/netvfs/libnetvfs-rs.so"

new_password() {
    od -An -N16 -tx1 /dev/urandom | tr -d ' \n'
}

begin() {
    name="netvfs-$1-$$"
    containers=$name
    work=$(mktemp -d)
    password=$(new_password)
    trap cleanup EXIT
    trap 'exit 1' INT TERM
}

cleanup() {
    [ "$keep" = 0 ] || return 0
    docker rm -fv $containers >/dev/null 2>&1 || true
    [ -z "${image:-}" ] || docker run --rm --user 0 --entrypoint sh -v "$work:/w" "$image" -c 'rm -rf /w/*' \
        >/dev/null 2>&1 || true
    rm -rf "$work"
}

shared_dirs() {
    mkdir -p "$@"
    chmod 777 "$@"
}

self_signed() {
    certs=$work/certs
    mkdir -p "$certs"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$certs/self.key" \
        -out "$certs/self.crt" -days 2 -subj "/CN=localhost" -addext subjectAltName=DNS:localhost 2>/dev/null
    chmod 644 "$certs"/*
}

serve() {
    docker build -q -t "$image" "$here/server" >/dev/null
    docker run -d --name "$name" -e TEST_PASSWORD="$password" "$@" "$image" >/dev/null
}

port_of() {
    docker port "$1" "$2/tcp" | head -n 1 | sed 's/.*://'
}

wait_for() {
    what=$1
    tries=$2
    shift 2
    until "$@" >/dev/null 2>&1; do
        tries=$((tries - 1))
        if [ "$tries" -le 0 ]; then
            echo "$what did not come up:" >&2
            for container in $containers; do
                docker logs "$container" >&2
            done
            exit 1
        fi
        sleep 0.5
    done
}

identified() {
    pin=$("$cli" --url "$url" identify | sed -n 2p) && [ -n "$pin" ]
}

remote() {
    NETVFS_SECRET="$password" "$cli" --url "$url" --host-key "$pin" "$@"
}

expect_code() {
    want=$1
    shift
    set +e
    "$@" >/dev/null 2>"$work/err"
    got=$?
    set -e
    if [ "$got" -ne "$want" ]; then
        echo "expected exit code $want, got $got: $*" >&2
        cat "$work/err" >&2
        return 1
    fi
}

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
        status=1
    fi
}

round_trip() {
    folder=$1
    [ -e "$work/cli.bin" ] || head -c 3000000 /dev/urandom > "$work/cli.bin"
    remote mkdir "CLI run"
    remote mkdir "CLI run"
    remote mkdir -p "CLI run/tree/inner"
    remote put "$work/cli.bin" "CLI run/tree/inner/cli.bin"
    [ -z "$folder" ] || cmp "$work/cli.bin" "$folder/CLI run/tree/inner/cli.bin"
    remote mv "CLI run/tree/inner/cli.bin" "CLI run/tree/moved.bin"
    remote mv "CLI run/tree" "CLI run/renamed"
    remote cp -r "CLI run/renamed" "CLI run/copied"
    for file in "CLI run/renamed/moved.bin" "CLI run/copied/moved.bin"; do
        [ -z "$folder" ] || cmp "$work/cli.bin" "$folder/$file"
        rm -f "$work/cli.out"
        remote get "$file" "$work/cli.out"
        cmp "$work/cli.bin" "$work/cli.out"
    done
    remote ls "CLI run/copied" | grep -q ' inner$'
    remote rmdir "CLI run/copied/inner"
    remote rm -r "CLI run"
    [ -z "$folder" ] || [ ! -e "$folder/CLI run" ]
    expect_code 19 remote stat "CLI run"
}

conformance() {
    { echo '{ "targets": ['; cat; echo '] }'; } > "$work/conformance.json"
    (umask 000 && NETVFS_CONFORMANCE_SECRET="$password" NETVFS_CONFORMANCE_CONFIG="$work/conformance.json" \
        "$build/tests/conformance/tst_conformance") || status=1
}
