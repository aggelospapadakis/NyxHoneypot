#!/bin/sh
# Runs both rotations once at start (production's timers are Persistent=true,
# so a missed run is caught up; logrotate's own state file keeps "daily"
# from rotating twice), then every day at 00:00 UTC.
set -eu

STATE=/var/lib/logrotate
mkdir -p "$STATE/opencanary"
chown 994:985 "$STATE/opencanary"

rotate() {
  # opencanary-logrotate.service: User=opencanary, no capabilities
  setpriv --reuid=994 --regid=985 --clear-groups \
    --inh-caps=-all --bounding-set=-all --no-new-privs \
    logrotate -s "$STATE/opencanary/status" /etc/opencanary-logrotate.conf || echo "logrotate: opencanary rotation failed" >&2
  # stock logrotate.service: root
  logrotate -s "$STATE/root.status" /etc/logrotate.d/fakeshell || echo "logrotate: fakeshell rotation failed" >&2
}

rotate
while true; do
  now=$(date -u +%s)
  sleep $(( 86400 - now % 86400 ))
  rotate
done
