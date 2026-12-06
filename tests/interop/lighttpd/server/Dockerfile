# SPDX-License-Identifier: LGPL-2.1-or-later
FROM mirror.gcr.io/library/ubuntu:24.04
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends lighttpd lighttpd-mod-webdav \
        lighttpd-mod-openssl lighttpd-mod-authn-file \
    && rm -rf /var/lib/apt/lists/*
COPY lighttpd.conf /etc/netvfs-lighttpd.conf
COPY start.sh /usr/local/bin/netvfs-start
RUN chmod 0755 /usr/local/bin/netvfs-start
EXPOSE 8443
CMD ["/usr/local/bin/netvfs-start"]
