# Production scanwatch.service: a oneshot that loads /etc/scanwatch.nft.
FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends nftables \
    && rm -rf /var/lib/apt/lists/*

COPY scanwatch.nft /etc/scanwatch/scanwatch.nft
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
