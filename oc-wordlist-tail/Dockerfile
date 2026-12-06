# Mirrors production: Debian 13 (trixie) system Python 3.13, script at
# production's /usr/local/sbin path, run as production's "oc-wordlist" user.
# Network access is removed entirely by `network_mode: none` in compose
# (production: IPAddressDeny=any, RestrictAddressFamilies=AF_UNIX).
FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -r -g 984 oc-wordlist \
    && useradd -r -u 993 -g 984 -d /nonexistent -M -s /usr/sbin/nologin oc-wordlist

COPY oc-wordlist-tail.py /usr/local/sbin/oc-wordlist-tail.py
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/sbin/oc-wordlist-tail.py /usr/local/bin/docker-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
