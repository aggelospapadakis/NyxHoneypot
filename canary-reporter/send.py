#!/usr/bin/env python3
"""Report correlated sources to AbuseIPDB. Dry run unless --send is given.

  python3 send.py opencanary.log --allow YOUR.PUBLIC.IP
  ABUSEIPDB_API_KEY=... python3 send.py opencanary.log --allow YOUR.PUBLIC.IP --send
"""
import argparse, ipaddress, json, os, sys, tomllib, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
import correlate

URL = "https://api.abuseipdb.com/api/v2/report"
CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


def load_state(path):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return {"ips": {}, "day": "", "sent_today": 0}
    # A corrupt state file raises on purpose: better to stop than to re-report everything.


def save_state(path, state):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state))
    tmp.replace(path)


def post(report, key):
    req = urllib.request.Request(URL, data=urllib.parse.urlencode(report).encode(),
                                 headers={"Key": key, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def whitelisted(ip, key):
    """True/False from AbuseIPDB's own whitelist flag, None if the check failed."""
    req = urllib.request.Request(CHECK_URL + "?" + urllib.parse.urlencode({"ipAddress": ip}),
                                 headers={"Key": key, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)["data"].get("isWhitelisted") is True
    except (OSError, ValueError, KeyError):
        return None


def load_networks(path):
    lines = (line.split("#")[0].strip() for line in path.read_text().splitlines())
    return [ipaddress.ip_network(line, strict=False) for line in lines if line]


def read_lines(path):
    """Lines of the log, preceded by the last rotated file so 24 h windows survive rotation."""
    if path == "-":
        yield from sys.stdin
        return
    old = Path(path + ".1")
    for p in ([old] if old.exists() else []) + [Path(path)]:
        with open(p, errors="replace") as f:
            yield from f


def run(events, rules, state, now, *, send=False, key=None, cooldown_h=24,
        max_age_h=24, sensor="CHANGE-ME", daily_limit=1000, post=post, check=whitelisted, save=lambda s: None, out=print):
    today = now.date().isoformat()
    if state["day"] != today:
        state["day"], state["sent_today"] = today, 0
    fresh = []
    for e in events:
        last = state["ips"].get(e["ip"])
        if e["time"] < now - timedelta(hours=max_age_h):
            continue
        if last:
            if now - datetime.fromisoformat(last["sent"]) < timedelta(hours=cooldown_h):
                continue
            if e["time"] <= datetime.fromisoformat(last["event"]):
                continue
        fresh.append(e)
    done = 0
    for report in correlate.reports(fresh, rules, sensor):
        if state["sent_today"] + (0 if send else done) >= daily_limit:
            out("Daily limit reached, stopping.")
            break
        if not send:
            out("DRY-RUN " + json.dumps(report))
            done += 1
            continue
        listed = check(report["ip"], key)
        if listed is None:
            out("Whitelist check failed, stopping.")
            break
        newest = max(e["time"] for e in fresh if e["ip"] == report["ip"])
        remember = {"sent": now.isoformat(), "event": newest.isoformat()}
        if listed:
            out(f"{report['ip']}: whitelisted by AbuseIPDB, skipped")
            state["ips"][report["ip"]] = remember  # don't spend a check on it every run
            save(state)
            continue
        status, body = post(report, key)
        if status == 429 and "same IP" in body:
            out(f"{report['ip']}: reported too recently, skipped")
            continue
        if status == 422:
            out(f"{report['ip']}: rejected, skipped: {body[:200]}")
            continue
        if status != 200:
            out(f"HTTP {status}, stopping: {body[:200]}")
            break
        state["ips"][report["ip"]] = remember
        state["sent_today"] += 1
        save(state)
        done += 1
        out(f"reported {report['ip']}")
    return done


def main():
    here = Path(__file__).parent
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("events", help="OpenCanary JSON-lines log, or - for stdin")
    ap.add_argument("--allow", action="append", default=[], help="IP or CIDR never to report")
    ap.add_argument("--send", action="store_true", help="really submit reports")
    ap.add_argument("--state", type=Path, default=here / "state.json")
    ap.add_argument("--cooldown-hours", type=float, default=24)
    ap.add_argument("--daily-limit", type=int, default=1000)
    args = ap.parse_args()
    if args.cooldown_hours < 0.25:
        ap.error("cooldown must be at least 0.25 hours (15 minutes)")
    key = os.environ.get("ABUSEIPDB_API_KEY")
    if args.send and not key:
        ap.error("set ABUSEIPDB_API_KEY to use --send")
    allow = [ipaddress.ip_network(a, strict=False) for a in args.allow]
    allow += load_networks(here / "scanners.txt")
    config = tomllib.loads((here / "rules.toml").read_text())
    if args.send and config["sensor_name"] in ("", "CHANGE-ME"):
        ap.error("set sensor_name in rules.toml before using --send (it appears in public reports)")
    events = [e for e in (correlate.parse(line, allow) for line in read_lines(args.events)) if e]
    n = run(events, config["rule"], load_state(args.state), datetime.now(timezone.utc), send=args.send,
            key=key, sensor=config["sensor_name"], cooldown_h=args.cooldown_hours, daily_limit=args.daily_limit,
            save=lambda s: save_state(args.state, s))
    print(f"{n} report(s) {'sent' if args.send else 'would be sent'}", file=sys.stderr)


if __name__ == "__main__":
    main()
