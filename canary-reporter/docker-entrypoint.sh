#!/bin/sh
# Production schedule (canary-reporter.timer -> .service):
#   OnBootSec=5min, OnCalendar=*:0/15, RandomizedDelaySec=60
#   ExecStart=/usr/bin/python3 -B /opt/canary-reporter/send.py \
#     /var/tmp/opencanary.log --state /var/lib/canary-reporter/state.json $REPORTER_ARGS
#   User=canary-reporter, StateDirectory=canary-reporter, Nice=10,
#   TimeoutStartSec=10min
# send.py stays a dry run (prints drafts, contacts nobody) unless --send is
# in REPORTER_ARGS, or REPORT_SEND=true.
set -eu

ARGS="${REPORTER_ARGS:-}"
if [ "${REPORT_SEND:-false}" = "true" ]; then
  case " $ARGS " in *" --send "*) ;; *) ARGS="$ARGS --send" ;; esac
fi
case " $ARGS " in
  *" --send "*)
    if [ -z "${ABUSEIPDB_API_KEY:-}" ]; then
      echo "canary-reporter: --send requested but ABUSEIPDB_API_KEY is not set in .env" >&2
      exit 1
    fi ;;
esac

mkdir -p /var/lib/canary-reporter
chown 997:986 /var/lib/canary-reporter; chmod 0755 /var/lib/canary-reporter

run_once() {
  # shellcheck disable=SC2086
  setpriv --reuid=997 --regid=986 --clear-groups \
    --inh-caps=-all --bounding-set=-all --no-new-privs \
    timeout 600 nice -n 10 python3 -B /opt/canary-reporter/send.py \
    /var/tmp/opencanary.log --state /var/lib/canary-reporter/state.json $ARGS || true
}

sleep 300
while true; do
  run_once
  # next quarter hour (*:00/15/30/45) plus 0-60 s random delay
  now=$(date -u +%s)
  sleep $(( 900 - now % 900 + $(od -An -N1 -tu1 /dev/urandom) % 61 ))
done
