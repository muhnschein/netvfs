#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
printf 'alice:%s\n' "$TEST_PASSWORD" > /etc/lighttpd/users
chown www-data /etc/lighttpd/users /var/cache/lighttpd
chmod 0600 /etc/lighttpd/users
exec lighttpd -D -f /etc/netvfs-lighttpd.conf
