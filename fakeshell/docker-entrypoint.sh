#!/bin/sh
# Root-only setup, then drop to the unprivileged "fakeshell" user with no
# capabilities (production: fakeshell.service / fakeshell-telnet.service,
# User=fakeshell).
set -eu

case "${1:-}" in
  ssh_server|telnet_server) ;;
  *) echo "usage: docker-entrypoint.sh ssh_server|telnet_server" >&2; exit 2 ;;
esac

mkdir -p /etc/honeypot /var/log/honeypot

# Host key, generated once per volume. Production's key is RSA 2048 in
# OpenSSH format, root:fakeshell 0640 (key size is part of the SSH
# fingerprint scanners record, so it matches production's).
KEY_PATH=/etc/honeypot/fakeshell_host_key
if [ "$1" = ssh_server ] && [ ! -f "$KEY_PATH" ]; then
  ssh-keygen -t rsa -b 2048 -f "$KEY_PATH" -N "" -q
fi
if [ -f "$KEY_PATH" ]; then
  chown 0:982 "$KEY_PATH"; chmod 0640 "$KEY_PATH"
fi

# LLM tripwire flag + honeytoken beacon host (production: root-owned files
# in /etc/honeypot, 0644).
TRIPWIRE_FLAG=/etc/honeypot/llm_tripwire_enabled
if [ "${LLM_TRIPWIRE_ENABLED:-true}" = "true" ]; then
  touch "$TRIPWIRE_FLAG"; chmod 0644 "$TRIPWIRE_FLAG"
else
  rm -f "$TRIPWIRE_FLAG"
fi
BEACON_FILE=/etc/honeypot/beacon_host
if [ -n "${BEACON_HOST:-}" ]; then
  printf '%s\n' "$BEACON_HOST" > "$BEACON_FILE"; chmod 0644 "$BEACON_FILE"
else
  rm -f "$BEACON_FILE"
fi

# Production: /var/log/honeypot is fakeshell:fakeshell 0755 and the
# fakeshell-*.jsonl files are fakeshell:fakeshell 0644 (the correlator's own
# files in the same directory stay root-owned, as in production).
chown 991:982 /var/log/honeypot; chmod 0755 /var/log/honeypot
for f in /var/log/honeypot/fakeshell-*; do
  [ -e "$f" ] && chown 991:982 "$f"
done

cd /opt
exec setpriv --reuid=991 --regid=982 --clear-groups \
  --inh-caps=-all --bounding-set=-all --no-new-privs \
  python3 -B -m "fakeshell.$1"
