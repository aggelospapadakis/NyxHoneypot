#!/usr/bin/env python3
"""
Campaign correlator for the honeypot stack.

Reads already-captured attack data from webtrap, fakeshell, and OpenCanary
logs, and groups source IPs that share strong indicators (identical payload
hash, identical full credential set, identical lateral-movement command
sequence, a distinctive shared User-Agent) into "campaigns" - the idea being
that the same actor/tooling often rotates source IPs but reuses payloads,
scripts, and credential lists.

This is passive post-processing only: it never fetches anything from
attacker-referenced infrastructure, it only correlates data attackers already
sent to the honeypot.

Output: appends one JSON line per detected cluster to
/var/log/honeypot/campaign-clusters.jsonl, which Alloy tails into Loki like
every other honeypot log source.
"""
import json
import hashlib
import os
import sys
from collections import defaultdict
from datetime import datetime, timezone, timedelta

WEBTRAP_LOG = "/var/log/webtrap/events.jsonl"
FAKESHELL_SESSIONS = [
    "/var/log/honeypot/fakeshell-sessions.jsonl",
    "/var/log/honeypot/fakeshell-sessions.jsonl.1",
]
OPENCANARY_LOG = "/var/tmp/opencanary.log"
OUTPUT_LOG = "/var/log/honeypot/campaign-clusters.jsonl"
STATE_FILE = "/var/log/honeypot/campaign-correlator.state.json"

LOOKBACK_HOURS = 24


def _iter_jsonl(path):
    if not os.path.exists(path):
        return
    try:
        with open(path, "r", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue
    except Exception:
        return


def _parse_time(value):
    if not value:
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except Exception:
            return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z",
                "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(value, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    return None


def collect_webtrap(cutoff):
    by_ip = defaultdict(lambda: {"hashes": set(), "paths": set(),
                                  "user_agents": set(), "hits": 0})
    for rec in _iter_jsonl(WEBTRAP_LOG):
        t = _parse_time(rec.get("time"))
        if t and t < cutoff:
            continue
        ip = rec.get("src_ip")
        if not ip:
            continue
        d = by_ip[ip]
        h = rec.get("body_sha256")
        if h:
            d["hashes"].add(h)
        if rec.get("path"):
            d["paths"].add(rec["path"])
        if rec.get("user_agent"):
            d["user_agents"].add(rec["user_agent"])
        d["hits"] += 1
    return by_ip


def collect_fakeshell(cutoff):
    by_ip = defaultdict(lambda: {"usernames": set(), "cred_pairs": set(),
                                  "cmd_seq_hashes": set(), "high_signal": False})
    for path in FAKESHELL_SESSIONS:
        for rec in _iter_jsonl(path):
            t = _parse_time(rec.get("started"))
            if t and t < cutoff:
                continue
            ip = rec.get("source_ip")
            if not ip:
                continue
            d = by_ip[ip]
            user = rec.get("username")
            if user:
                d["usernames"].add(user)
            cmds = rec.get("commands") or []
            cmd_texts = []
            for c in cmds:
                if isinstance(c, str):
                    cmd_texts.append(c)
                elif isinstance(c, dict):
                    cmd_texts.append(str(c.get("cmd") or c.get("command") or c))
            if cmd_texts:
                seq_hash = hashlib.sha256(
                    "\n".join(cmd_texts).encode("utf-8", "replace")
                ).hexdigest()
                d["cmd_seq_hashes"].add(seq_hash)
            if rec.get("high_signal_lateral_movement") or rec.get("llm_tripwire_triggered"):
                d["high_signal"] = True
    return by_ip


def collect_opencanary(cutoff):
    by_ip = defaultdict(lambda: {"cred_pairs": set(), "logtypes": set()})
    for rec in _iter_jsonl(OPENCANARY_LOG):
        t = _parse_time(rec.get("utc_time"))
        if t and t < cutoff:
            continue
        ip = rec.get("src_host")
        if not ip:
            continue
        d = by_ip[ip]
        logtype = rec.get("logtype")
        if logtype is not None:
            d["logtypes"].add(str(logtype))
        logdata = rec.get("logdata") or {}
        if isinstance(logdata, dict):
            u = logdata.get("USERNAME") or logdata.get("username")
            p = logdata.get("PASSWORD") or logdata.get("password")
            if u and p:
                d["cred_pairs"].add((u, p))
    return by_ip


def build_fingerprints(cutoff):
    webtrap = collect_webtrap(cutoff)
    fakeshell = collect_fakeshell(cutoff)
    opencanary = collect_opencanary(cutoff)

    all_ips = set(webtrap) | set(fakeshell) | set(opencanary)
    fp = {}
    for ip in all_ips:
        w = webtrap.get(ip, {})
        f = fakeshell.get(ip, {})
        o = opencanary.get(ip, {})
        cred_pairs = set(f.get("cred_pairs", set())) | set(o.get("cred_pairs", set()))
        sensors = []
        if ip in webtrap:
            sensors.append("webtrap")
        if ip in fakeshell:
            sensors.append("fakeshell")
        if ip in opencanary:
            sensors.append("opencanary")
        fp[ip] = {
            "payload_hashes": w.get("hashes", set()),
            "paths": w.get("paths", set()),
            "user_agents": w.get("user_agents", set()),
            "cred_pairs": cred_pairs,
            "usernames": f.get("usernames", set()),
            "cmd_seq_hashes": f.get("cmd_seq_hashes", set()),
            "high_signal": f.get("high_signal", False),
            "sensors_touched": sensors,
        }
    return fp


GENERIC_UA_PREFIXES = ("mozilla/5.0", "curl/", "python-requests/", "go-http-client",
                        "wget/", "-")


def _is_distinctive_ua(ua):
    if not ua:
        return False
    low = ua.strip().lower()
    if len(low) < 8:
        return False
    return not any(low.startswith(p) for p in GENERIC_UA_PREFIXES)


def cluster(fp):
    clusters = []

    def add_clusters_for(signal_name, key_fn):
        groups = defaultdict(set)
        for ip, data in fp.items():
            for key in key_fn(data):
                groups[key].add(ip)
        for key, ips in groups.items():
            if len(ips) > 1:
                clusters.append({
                    "signal_type": signal_name,
                    "signal_value": key,
                    "source_ips": sorted(ips),
                    "ip_count": len(ips),
                })

    add_clusters_for("payload_sha256", lambda d: d["payload_hashes"])
    add_clusters_for("credential_pair", lambda d: {f"{u}:{p}" for u, p in d["cred_pairs"]})
    add_clusters_for("command_sequence", lambda d: d["cmd_seq_hashes"])
    add_clusters_for("distinctive_user_agent",
                     lambda d: {ua for ua in d["user_agents"] if _is_distinctive_ua(ua)})

    return clusters


def _load_state():
    try:
        with open(STATE_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return {}


def _save_state(state):
    try:
        os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
        tmp = STATE_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(state, f)
        os.replace(tmp, STATE_FILE)
    except Exception as e:
        print(f"[campaign_correlator] failed to save state: {e}", file=sys.stderr)


def main():
    cutoff = datetime.now(timezone.utc) - timedelta(hours=LOOKBACK_HOURS)
    fp = build_fingerprints(cutoff)
    clusters = cluster(fp)
    state = _load_state()

    now = datetime.now(timezone.utc).isoformat()
    written = 0
    try:
        os.makedirs(os.path.dirname(OUTPUT_LOG), exist_ok=True)
        with open(OUTPUT_LOG, "a") as out:
            for c in clusters:
                key = f"{c['signal_type']}:{c['signal_value']}"
                prev_ips = state.get(key)
                current_ips = c["source_ips"]
                if prev_ips == current_ips:
                    continue  # already reported, membership unchanged - skip
                record = {
                    "time": now,
                    "signal_type": c["signal_type"],
                    "signal_value": c["signal_value"],
                    "source_ips": current_ips,
                    "ip_count": c["ip_count"],
                    "new_cluster": prev_ips is None,
                }
                out.write(json.dumps(record) + "\n")
                written += 1
                state[key] = current_ips
    except Exception as e:
        print(f"[campaign_correlator] failed to write output: {e}", file=sys.stderr)
        return 1

    _save_state(state)
    print(f"[campaign_correlator] analyzed {len(fp)} source IPs over last "
          f"{LOOKBACK_HOURS}h, wrote {written} new/changed cluster records "
          f"({len(clusters)} total clusters this run)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
