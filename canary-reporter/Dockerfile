# Mirrors production: Debian 13 (trixie) system Python 3.13 (stdlib-only,
# tomllib included), files at production's /opt/canary-reporter, run as
# production's dedicated "canary-reporter" user.
FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -r -g 986 canary-reporter \
    && useradd -r -u 997 -g 986 -d /home/canary-reporter -M -s /usr/sbin/nologin canary-reporter

WORKDIR /opt/canary-reporter
COPY correlate.py send.py credential_intel.py rules.toml scanners.txt /opt/canary-reporter/
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
