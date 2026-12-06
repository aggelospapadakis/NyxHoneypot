#!/usr/bin/env python3
"""Match OpenCanary JSON events against rules.toml and print report drafts.

Dry run only: this script never contacts AbuseIPDB.
Usage: python3 correlate.py events.jsonl [--allow CIDR ...]
"""
import argparse, ipaddress, json, sys, tomllib
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path


def parse(line, allow):
    """Return a usable event, or None."""
    try:
        e = json.loads(line)
        ip = ipaddress.ip_address(e["src_host"])
        when = datetime.fromisoformat(e["utc_time"]).replace(tzinfo=timezone.utc)
        logtype, port = int(e["logtype"]), int(e["dst_port"])
    except (ValueError, KeyError, TypeError):
        return None
    if not ip.is_global or any(ip in net for net in allow):
        return None
    data = e.get("logdata") if isinstance(e.get("logdata"), dict) else {}
    return {"ip": str(ip), "time": when, "logtype": logtype, "dst_port": port,
            "PATH": data.get("PATH")}


def match(events, rule):
    """Return {ip: (peak_count, time_of_peak)} for sources that cross the threshold."""
    window = timedelta(minutes=rule["window_minutes"])
    field = rule.get("distinct")
    recent, values, hits = defaultdict(deque), defaultdict(Counter), {}
    for e in events:
        if e["logtype"] not in rule["logtypes"]:
            continue
        value = str(e.get(field)) if field else None
        q, seen = recent[e["ip"]], values[e["ip"]]
        q.append((e["time"], value))
        seen[value] += 1
        while e["time"] - q[0][0] > window:
            _, old = q.popleft()
            seen[old] -= 1
            if not seen[old]:
                del seen[old]
        count = len(seen) if field else len(q)
        if count >= rule["threshold"] and count > hits.get(e["ip"], (0,))[0]:
            hits[e["ip"]] = (count, e["time"])
    return hits


def reports(events, rules, sensor="CHANGE-ME"):
    """One merged report per source IP (AbuseIPDB limits repeats of the same IP)."""
    events = sorted(events, key=lambda e: e["time"])
    found = defaultdict(list)
    for rule in sorted(rules, key=lambda r: r.get("fallback", False)):
        for ip, (count, when) in match(events, rule).items():
            if rule.get("fallback") and ip in found:
                continue
            found[ip].append((rule, count, when))
    for ip, matched in sorted(found.items()):
        # The comment holds only rule names and counts: no credentials, paths or hosts.
        parts = [f"[{r['name']}] {n} {r['description']} within {r['window_minutes']} min"
                 for r, n, _ in matched]
        yield {
            "ip": ip,
            "categories": ",".join(map(str, sorted({c for r, _, _ in matched for c in r["categories"]}))),
            "comment": (f"{sensor} honeypot: " + "; ".join(parts))[:1024],
            "timestamp": max(w for *_, w in matched).isoformat(timespec="seconds"),
        }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("events", help="JSON-lines file, or - for stdin")
    ap.add_argument("--rules", default=Path(__file__).with_name("rules.toml"))
    ap.add_argument("--allow", action="append", default=[], help="IP or CIDR to skip")
    args = ap.parse_args()
    allow = [ipaddress.ip_network(a, strict=False) for a in args.allow]
    with open(args.rules, "rb") as f:
        config = tomllib.load(f)
    src = sys.stdin if args.events == "-" else open(args.events, errors="replace")
    events = [e for e in (parse(line, allow) for line in src) if e]
    for r in reports(events, config["rule"], config["sensor_name"]):
        print(json.dumps(r))


if __name__ == "__main__":
    main()
