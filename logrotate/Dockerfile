# Production has two nightly rotations that the release was missing:
#   opencanary-logrotate.timer -> logrotate /etc/opencanary-logrotate.conf as
#     the unprivileged "opencanary" user, network-isolated (PrivateNetwork)
#   Debian's stock logrotate.timer (root) -> /etc/logrotate.d/fakeshell
# Both config files are production's, byte for byte.
FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends logrotate \
    && rm -rf /var/lib/apt/lists/*

# Same uids/gids as production, so "create 0644 fakeshell fakeshell" and the
# opencanary-owned log resolve to the same owners the sensors use.
RUN groupadd -r -g 985 opencanary \
    && useradd -r -u 994 -g 985 -d /nonexistent -M -s /usr/sbin/nologin opencanary \
    && groupadd -r -g 982 fakeshell \
    && useradd -r -u 991 -g 982 -d /home/fakeshell -M -s /usr/sbin/nologin fakeshell

COPY opencanary-logrotate.conf /etc/opencanary-logrotate.conf
COPY fakeshell /etc/logrotate.d/fakeshell
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0644 /etc/opencanary-logrotate.conf /etc/logrotate.d/fakeshell \
    && chmod 0755 /usr/local/bin/docker-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
