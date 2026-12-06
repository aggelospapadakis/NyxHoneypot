#!/bin/sh
# Builds /etc/opencanary-alertd/config.json from env vars at container start
# (alertd.py reads its secrets from that file, never from the environment).
# The file only exists on a tmpfs inside the running container - never in
# the image or a volume. Ownership/modes match production:
#   /etc/opencanary-alertd           root:opencanary-alertd 0750
#   /etc/opencanary-alertd/config.json root:opencanary-alertd 0640
# Then drops to the opencanary-alertd user with no capabilities, UMask=0077.
set -eu

if [ -z "${TELEGRAM_BOT_TOKEN:-}" ] || [ -z "${TELEGRAM_CHAT_ID:-}" ]; then
  echo "alertd: set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in .env to use the alerting profile" >&2
  exit 1
fi

umask 0077
mkdir -p /etc/opencanary-alertd
python3 - <<'PY'
import json, os
with open("/etc/opencanary-alertd/config.json", "w") as f:
    json.dump({"telegram_bot_token": os.environ["TELEGRAM_BOT_TOKEN"],
               "telegram_chat_id": os.environ["TELEGRAM_CHAT_ID"]}, f)
PY
chown 0:981 /etc/opencanary-alertd /etc/opencanary-alertd/config.json
chmod 0750 /etc/opencanary-alertd; chmod 0640 /etc/opencanary-alertd/config.json

# Production: ReadWritePaths=/var/lib/opencanary-alertd /var/log/opencanary-alertd
# (Root here has no DAC_OVERRIDE: open the dirs first so a restart can still
# traverse what the previous start locked down.)
mkdir -p /var/lib/opencanary-alertd /var/log/opencanary-alertd
chmod 0755 /var/lib/opencanary-alertd /var/log/opencanary-alertd
chown -R 990:981 /var/lib/opencanary-alertd /var/log/opencanary-alertd
chmod 0750 /var/lib/opencanary-alertd /var/log/opencanary-alertd

exec setpriv --reuid=990 --regid=981 --clear-groups \
  --inh-caps=-all --bounding-set=-all --no-new-privs \
  python3 /opt/opencanary-alertd/alertd.py
