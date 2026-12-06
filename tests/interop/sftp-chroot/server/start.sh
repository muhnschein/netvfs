#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
printf 'alice:%s\n' "$TEST_PASSWORD" | chpasswd
chown alice /srv/chroot/data
ssh-keygen -A >/dev/null
exec /usr/sbin/sshd -D -e
