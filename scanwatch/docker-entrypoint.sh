#!/bin/sh
# Loads the scanwatch table into the HOST network namespace (this container
# runs with network_mode: host + NET_ADMIN), then waits. On container stop
# the table is removed again, so `docker compose down` doesn't leave a
# host firewall behind.
set -eu

RULES=/etc/scanwatch/scanwatch.nft
TMP=$(mktemp)
if [ -n "${SCANWATCH_ADMIN_SSH_CIDR:-}" ]; then
  case "$SCANWATCH_ADMIN_SSH_CIDR" in
    *[!0-9./]*|"") echo "scanwatch: SCANWATCH_ADMIN_SSH_CIDR must be an IPv4 CIDR" >&2; exit 1 ;;
  esac
  sed "s|# @ADMIN_SSH_RULE@|tcp dport 22 ip saddr != ${SCANWATCH_ADMIN_SSH_CIDR} drop|" "$RULES" > "$TMP"
else
  sed "/# @ADMIN_SSH_RULE@/d" "$RULES" > "$TMP"
fi

nft -c -f "$TMP"
nft -f "$TMP"
rm -f "$TMP"
echo "scanwatch: rules loaded"

cleanup() { nft delete table ip scanwatch 2>/dev/null || true; echo "scanwatch: rules removed"; exit 0; }
trap cleanup TERM INT
sleep infinity &
wait $!
