# SPDX-License-Identifier: LGPL-2.1-or-later
FROM mirror.gcr.io/library/ubuntu:24.04
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nginx-light \
        libnginx-mod-http-dav-ext apache2-utils \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/nginx/sites-enabled/default
COPY nginx.conf /etc/nginx/conf.d/netvfs.conf
COPY start.sh /usr/local/bin/netvfs-start
RUN chmod 0755 /usr/local/bin/netvfs-start
EXPOSE 443
CMD ["/usr/local/bin/netvfs-start"]
