#!/bin/sh
# Production: /var/lib/opencanary is oc-wordlist:oc-wordlist 0750, the two
# wordlists 0600. Fix ownership on the volume, then drop to oc-wordlist with
# no capabilities.
set -eu

# Root here has no DAC_OVERRIDE, so open the directory up first (FOWNER),
# fix its contents, then lock it down again - otherwise a restart can't
# traverse the 0750 directory it locked on the previous start.
mkdir -p /var/lib/opencanary
chmod 0755 /var/lib/opencanary
chown -R 993:984 /var/lib/opencanary
find /var/lib/opencanary -mindepth 1 -type f -exec chmod 0600 {} +
chmod 0750 /var/lib/opencanary

umask 0077
exec setpriv --reuid=993 --regid=984 --clear-groups \
  --inh-caps=-all --bounding-set=-all --no-new-privs \
  python3 -B /usr/local/sbin/oc-wordlist-tail.py
