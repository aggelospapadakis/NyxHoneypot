#!/bin/sh
# Obtains a Let's Encrypt certificate for webtrap once, then renews it on
# production's schedule (webtrap-cert.timer: 03:17 and 15:17 UTC, plus up
# to 1 h random delay). Validation is HTTP-01 through webtrap itself: certbot
# writes the challenge into the shared webtrap-acme volume and webtrap
# serves it on port 80 (--acme-dir), so webtrap must be running and port 80
# reachable from the internet.
#
# Configure in .env (see CONFIGURATION.md):
#   LETSENCRYPT_DOMAIN   a DNS name pointing at this host, or
#   LETSENCRYPT_IP       this host's public IPv4 (short-lived IP certificate,
#                        which is what production uses)
#   LETSENCRYPT_EMAIL    optional, for expiry notices from Let's Encrypt
#   LETSENCRYPT_STAGING  true = Let's Encrypt's test CA (untrusted certs,
#                        generous rate limits) - use it for a first try
set -eu

NAME=webtrap
WEBROOT=/var/lib/webtrap-acme
HOOK=/usr/local/sbin/webtrap-cert-deploy
LIVE=/etc/letsencrypt/live/$NAME

DOMAIN="${LETSENCRYPT_DOMAIN:-}"
IP="${LETSENCRYPT_IP:-}"
if [ -n "$DOMAIN" ] && [ -n "$IP" ]; then
  echo "webtrap-cert: set LETSENCRYPT_DOMAIN or LETSENCRYPT_IP in .env, not both" >&2; exit 1
fi
if [ -z "$DOMAIN" ] && [ -z "$IP" ]; then
  echo "webtrap-cert: set LETSENCRYPT_DOMAIN or LETSENCRYPT_IP in .env to use the letsencrypt profile" >&2; exit 1
fi

COMMON="--non-interactive --agree-tos --webroot -w $WEBROOT --cert-name $NAME --key-type ecdsa --deploy-hook $HOOK"
if [ -n "${LETSENCRYPT_EMAIL:-}" ]; then
  COMMON="$COMMON --email $LETSENCRYPT_EMAIL"
else
  COMMON="$COMMON --register-unsafely-without-email"
fi
[ "${LETSENCRYPT_STAGING:-false}" = "true" ] && COMMON="$COMMON --test-cert"

if [ -n "$IP" ]; then
  case "$IP" in *[!0-9.]*) echo "webtrap-cert: LETSENCRYPT_IP must be an IPv4 address" >&2; exit 1 ;; esac
  # Let's Encrypt only issues IP certificates under the "shortlived"
  # profile (about 6 days); the twice-daily renewal below keeps up with it.
  IDENT="--ip-address $IP --preferred-profile shortlived"
else
  IDENT="-d $DOMAIN"
fi

umask 022   # production: UMask=0022, so webtrap's user can read the challenge files
mkdir -p "$WEBROOT/.well-known/acme-challenge"

# First issuance. --keep-until-expiring makes this a no-op while the existing
# certificate isn't due; if the name/IP or staging setting changed since the
# last run, force a new certificate instead.
MODE_FILE=/etc/letsencrypt/.webtrap-mode
MODE="$DOMAIN$IP staging=${LETSENCRYPT_STAGING:-false}"
FORCE=""
if [ -f "$MODE_FILE" ] && [ "$(cat "$MODE_FILE")" != "$MODE" ]; then
  echo "webtrap-cert: configuration changed ($(cat "$MODE_FILE") -> $MODE), requesting a new certificate"
  FORCE="--force-renewal"
fi
# shellcheck disable=SC2086
if ! certbot certonly $COMMON $IDENT --keep-until-expiring $FORCE; then
  # Let's Encrypt rate-limits failed validations: wait before Docker restarts us.
  echo "webtrap-cert: could not obtain a certificate (is port 80 reachable at $DOMAIN$IP?). Retrying in 1 h." >&2
  sleep 3600
  exit 1
fi
printf '%s' "$MODE" > "$MODE_FILE"

# A certificate that already existed (e.g. after the webtrap-tls volume was
# recreated) still has to reach webtrap.
if [ -f "$LIVE/fullchain.pem" ] && ! cmp -s "$LIVE/fullchain.pem" /etc/webtrap/cert.pem; then
  RENEWED_LINEAGE="$LIVE" "$HOOK" || true
fi

while true; do
  now=$(date -u +%s)
  day=$(( now - now % 86400 ))
  next=$(( day + 3*3600 + 17*60 ))                     # 03:17 UTC
  [ "$next" -le "$now" ] && next=$(( day + 15*3600 + 17*60 ))   # 15:17 UTC
  [ "$next" -le "$now" ] && next=$(( day + 86400 + 3*3600 + 17*60 ))
  jitter=$(( $(od -An -N2 -tu2 /dev/urandom) % 3600 ))
  sleep $(( next - now + jitter ))
  # shellcheck disable=SC2086
  certbot renew --quiet --deploy-hook $HOOK || echo "webtrap-cert: renewal failed, will retry at the next window" >&2
done
