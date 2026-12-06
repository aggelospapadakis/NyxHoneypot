# Mirrors production: Debian 13 (trixie) system Python 3.13;
# campaign_correlator.py is stdlib-only. Production runs it as root.
FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/correlator
COPY campaign_correlator.py /opt/correlator/campaign_correlator.py
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
