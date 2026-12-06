#!/bin/sh
# Production schedule (campaign-correlator.timer -> .service):
#   OnBootSec=5min, OnUnitActiveSec=15min
#   ExecStart=/usr/bin/python3 -I /opt/correlator/campaign_correlator.py
#   User=root, Nice=10, IOSchedulingClass=idle
set -eu

sleep 300
while true; do
  nice -n 10 ionice -c 3 python3 -I /opt/correlator/campaign_correlator.py || true
  sleep 900
done
