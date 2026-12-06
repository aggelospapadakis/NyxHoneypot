# Mirrors production: Debian 13 (trixie) system Python 3.13 (webtrap.py is
# stdlib-only), nftables for production's per-service firewall, openssl for
# the first-start self-signed certificate.
FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 nftables openssl \
    && rm -rf /var/lib/apt/lists/*

# Same uid/gid as the production "webtrap" system user. firewall.nft matches
# on `meta skuid "webtrap"`, so the name must resolve inside the container.
RUN groupadd -r -g 983 webtrap \
    && useradd -r -u 992 -g 983 -d /home/webtrap -M -s /usr/sbin/nologin webtrap

WORKDIR /opt/webtrap
COPY webtrap.py /opt/webtrap/webtrap.py
# Production's /etc/webtrap/firewall.nft, byte for byte. Kept outside
# /etc/webtrap because that path is the TLS volume.
COPY firewall.nft /usr/local/share/webtrap/firewall.nft
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY webtrap-supervisor /usr/local/bin/webtrap-supervisor
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh /usr/local/bin/webtrap-supervisor

EXPOSE 80 443 8000 8443 8888 2200

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
