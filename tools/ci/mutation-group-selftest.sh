#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -u

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
script="$root/tools/ci/mutation-group.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
status=0

cat >"$work/check" <<'CHECK'
#!/bin/sh
echo "checked $* sftp=$(printenv SFTP_SERVER) smb=$(printenv SMB_SERVER) share=$(printenv SMB_SHARE)"
case "$3" in */$FAILING.json) exit 1 ;; esac
CHECK
chmod +x "$work/check"
mkdir "$work/servers"
echo "SFTP_SERVER=one" >"$work/servers/sftp.env"
printf 'SMB_SERVER=two\nSMB_SHARE=a share\n' >"$work/servers/smb.env"

runs() {
    local want_code=$1 why=$2 failing=$3 want=$4 got code
    shift 4
    got=$(FAILING=$failing MUTATION_CHECK="$work/check" "$script" out "$work/servers" "$@" 2>&1)
    code=$?
    if [[ $code -eq $want_code && "$got" = "$want" ]]; then
        echo "selftest: ok   $why"
    else
        echo "selftest: FAIL $why -- exit $code, printed:" >&2
        echo "$got" >&2
        status=1
    fi
}

runs 0 "every list is checked in turn, each with its own servers only" none "== local
checked --build out $root/tests/mutations/local.json sftp= smb= share=
== sftp
checked --build out $root/tests/mutations/sftp.json sftp=one smb= share=
== smb
checked --build out $root/tests/mutations/smb.json sftp= smb=two share=a share
== cli
checked --build out $root/tests/mutations/cli.json sftp= smb= share=" local sftp smb cli
runs 1 "a list with survivors fails the job after the lists behind it ran" sftp "== sftp
checked --build out $root/tests/mutations/sftp.json sftp=one smb= share=
== cli
checked --build out $root/tests/mutations/cli.json sftp= smb= share=" sftp cli
runs 1 "survivors in the last list fail the job" cli "== sftp
checked --build out $root/tests/mutations/sftp.json sftp=one smb= share=
== cli
checked --build out $root/tests/mutations/cli.json sftp= smb= share=" sftp cli
runs 2 "no list prints usage" none \
    "Usage: mutation-group.sh <build dir> <dir of <list>.env files> <list>..."

exit "$status"
