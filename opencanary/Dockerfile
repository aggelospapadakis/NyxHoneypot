# Mirrors production: Debian 13 (trixie) system Python 3.13 + an isolated
# venv at /opt/opencanary/env holding OpenCanary 0.9.10 and production's
# exact dependency set, plus production's local patch to modules/ssh.py.
FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-venv nftables \
    && rm -rf /var/lib/apt/lists/*

# Same uid/gid as the production "opencanary" system user.
RUN groupadd -r -g 985 opencanary \
    && useradd -r -u 994 -g 985 -d /nonexistent -M -s /usr/sbin/nologin opencanary

COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/opencanary/env \
    && /opt/opencanary/env/bin/pip install --no-cache-dir --no-deps -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt

# Production patch (2026-12-02): Twisted >= 26.10 raises "Cannot send KEXINIT
# while key exchange state is '_KEY_EXCHANGE_REQUESTED'" from OpenCanary's
# legacy sendKexInit() resend; production wraps that call in
# try/except RuntimeError. This is production's patched file, byte for byte.
COPY patches/ssh.py /opt/opencanary/env/lib/python3.13/site-packages/opencanary/modules/ssh.py

COPY opencanary.conf /etc/opencanaryd/opencanary.conf
COPY egress.nft /etc/opencanary/egress.nft
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh

EXPOSE 21 1433 3306 3389 5000 6379 8001 8080 9418 2223 2323
EXPOSE 69/udp 123/udp 5060/udp

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
