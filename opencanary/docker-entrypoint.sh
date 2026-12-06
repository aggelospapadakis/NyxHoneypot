#!/bin/sh
# Starts as root only long enough to (1) load the IP-deny rules into this
# container's own network namespace and (2) fix ownership on the shared log
# volume, then drops to the unprivileged "opencanary" user with no
# capabilities - the same end state as production's opencanary.service.
set -eu

nft -f /etc/opencanary/egress.nft

# /var/tmp is the shared oc-logs volume. Production: /var/tmp is 1777 and
# opencanary.log* are opencanary:opencanary 0644.
chmod 1777 /var/tmp
for f in /var/tmp/opencanary.log*; do
  [ -e "$f" ] && chown 994:985 "$f"
done

# Same command line as production's ExecStart, minus --syslog (there is no
# syslog socket in a container; twistd's own log goes to stdout instead,
# i.e. `docker logs`).
exec setpriv --reuid=994 --regid=985 --clear-groups \
  --inh-caps=-all --bounding-set=-all --no-new-privs \
  /opt/opencanary/env/bin/python3 -B /opt/opencanary/env/bin/twistd \
  -n --pidfile= --prefix=opencanaryd -y /opt/opencanary/env/bin/opencanary.tac
