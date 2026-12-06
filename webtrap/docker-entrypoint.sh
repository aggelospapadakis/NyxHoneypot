#!/bin/sh
# Production webtrap.service, translated:
#   ExecStartPre=+/usr/sbin/nft -f /etc/webtrap/firewall.nft
#     -> loaded here into this container's own network namespace: at most 20
#        concurrent connections per source IP on the trap ports, and the
#        webtrap user may not open ANY new outbound connection.
#        "no firewall, no sensor": if loading fails, set -e stops startup.
#   User=webtrap, UMask=0027, LogsDirectory=webtrap (0750), no capabilities.
set -eu

nft -f /usr/local/share/webtrap/firewall.nft

CERT=/etc/webtrap/cert.pem
KEY=/etc/webtrap/key.pem
mkdir -p /etc/webtrap /var/log/webtrap /var/lib/webtrap-acme/.well-known/acme-challenge
rm -f /etc/webtrap/.reload

# webtrap.py only reads --cert/--key. Until a real certificate is installed
# (optional letsencrypt profile, or your own files in the webtrap-tls
# volume), generate a self-signed RSA-2048 pair once - production's original
# bootstrap certificate was the same kind.
if [ ! -f "$CERT" ] || [ ! -f "$KEY" ]; then
  CN="${WEBTRAP_DOMAIN:-localhost}"
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
    -keyout "$KEY" -out "$CERT" -subj "/CN=${CN}" >/dev/null 2>&1
fi
# This install's own bait passwords (the fake .env, config.json and AWS
# credentials, and the bait-reuse detector), created once and kept in the
# webtrap-tls volume so they survive restarts and rebuilds.
BAIT=/etc/webtrap/bait.json
python3 -I -B /opt/webtrap/webtrap.py --write-bait "$BAIT"

# Production: /etc/webtrap root:webtrap 0750, cert/key root:webtrap 0640.
chown 0:983 /etc/webtrap "$CERT" "$KEY" "$BAIT"
chmod 0750 /etc/webtrap; chmod 0640 "$CERT" "$KEY" "$BAIT"
# Challenge files written by the letsencrypt profile must be readable by webtrap.
chmod 0755 /var/lib/webtrap-acme /var/lib/webtrap-acme/.well-known /var/lib/webtrap-acme/.well-known/acme-challenge

# Production: /var/log/webtrap webtrap:webtrap 0750, events.jsonl 0640.
# (Root here has no DAC_OVERRIDE: open the dir first so a restart can still
# traverse what the previous start locked down.)
chmod 0755 /var/log/webtrap
chown -R 992:983 /var/log/webtrap
find /var/log/webtrap -mindepth 1 -type f -exec chmod 0640 {} +
chmod 0750 /var/log/webtrap

# The firewall is in place: give up NET_ADMIN, then hand over to the
# supervisor (runs webtrap.py as the webtrap user, restarts it for new
# certificates).
exec setpriv --bounding-set=-net_admin --inh-caps=-all /usr/local/bin/webtrap-supervisor
