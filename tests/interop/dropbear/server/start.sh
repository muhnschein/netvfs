#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
printf 'alice:%s\n' "$TEST_PASSWORD" | chpasswd
chown alice /srv/data
mkdir -p /etc/dropbear
dropbearkey -t ed25519 -f /etc/dropbear/ed25519 >/dev/null 2>&1
exec dropbear -F -E -p 2222 -r /etc/dropbear/ed25519
