#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu
htpasswd -bc /etc/nginx/htpasswd alice "$TEST_PASSWORD" >/dev/null 2>&1
chmod 0644 /etc/nginx/htpasswd
exec nginx -g 'daemon off;'
