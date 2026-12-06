#!/usr/bin/env python3
"""Rolling credential-intelligence dataset for OpenCanary captures.

Re-reads every OpenCanary structured log (current + rotated/gzipped) each
time it runs, so the dataset grows automatically as the honeypot keeps
running. Produces a sanitized JSON snapshot: unique usernames, passwords,
and username:password pairs actually submitted by real attackers, each
with a hit count -- intended as a real-world "credentials not to use"
reference, not a one-off report.

Read-only: never touches live OpenCanary config or services, never makes
outbound network calls, never writes anywhere except its own output file.

Usage: python3 credential_intel.py [--top N] [--out PATH]
"""
import argparse
import collections
import datetime
import glob
import gzip
import json
import sys

LOG_GLOB_PATTERNS = [
    "/var/tmp/opencanary.log",
    "/var/tmp/opencanary.log.*",
]


def open_any(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", errors="replace")
    return open(path, "r", errors="replace")


def iter_events():
    paths = set()
    for pat in LOG_GLOB_PATTERNS:
        paths.update(glob.glob(pat))
    for path in sorted(paths):
        try:
            with open_any(path) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        yield json.loads(line)
                    except (json.JSONDecodeError, ValueError):
                        continue
        except OSError as e:
            print(f"warning: could not read {path}: {e}", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--top", type=int, default=250,
                     help="how many entries to keep per list (default 250)")
    ap.add_argument("--out", default="/opt/canary-reporter/credential_intel.json",
                     help="output path")
    args = ap.parse_args()

    usernames = collections.Counter()
    passwords = collections.Counter()
    pairs = collections.Counter()
    src_ips = set()
    total_events = 0
    earliest = None
    latest = None

    for r in iter_events():
        total_events += 1
        ip = r.get("src_host")
        if ip:
            src_ips.add(ip)
        ts = r.get("utc_time")
        if ts:
            if earliest is None or ts < earliest:
                earliest = ts
            if latest is None or ts > latest:
                latest = ts
        ld = r.get("logdata") or {}
        u = ld.get("USERNAME")
        p = ld.get("PASSWORD")
        if u:
            usernames[u] += 1
        if p:
            passwords[p] += 1
        if u or p:
            pairs[f"{u}:{p}"] += 1

    snapshot = {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "source": "OpenCanary honeypot, real unsolicited internet traffic only",
        "window_start_utc": earliest,
        "window_end_utc": latest,
        "total_events_parsed": total_events,
        "unique_source_ips": len(src_ips),
        "unique_usernames": len(usernames),
        "unique_passwords": len(passwords),
        "unique_username_password_pairs": len(pairs),
        "top_usernames": [{"value": v, "hits": c} for v, c in usernames.most_common(args.top)],
        "top_passwords": [{"value": v, "hits": c} for v, c in passwords.most_common(args.top)],
        "top_username_password_pairs": [{"value": v, "hits": c} for v, c in pairs.most_common(args.top)],
    }

    with open(args.out, "w") as f:
        json.dump(snapshot, f, indent=2)

    print(f"wrote {args.out}")
    print(f"events={total_events} unique_ips={len(src_ips)} "
          f"unique_usernames={len(usernames)} unique_passwords={len(passwords)} "
          f"window={earliest} .. {latest}")


if __name__ == "__main__":
    main()
