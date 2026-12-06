# Mirrors production: Debian 13 (trixie) system Python 3.13; alertd.py is
# stdlib-only. Installed at production's path, run as production's
# dedicated "opencanary-alertd" user.
FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -r -g 981 opencanary-alertd \
    && useradd -r -u 990 -g 981 -d /home/opencanary-alertd -M -s /usr/sbin/nologin opencanary-alertd

COPY alertd.py /opt/opencanary-alertd/alertd.py
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /opt/opencanary-alertd/alertd.py /usr/local/bin/docker-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
