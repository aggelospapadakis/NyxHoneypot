#!/usr/bin/env python3
import json, re, time, os, sys
from pathlib import Path

LOG   = "/var/tmp/opencanary.log"
ULIST = Path("/var/lib/opencanary/username.txt")
PLIST = Path("/var/lib/opencanary/password.txt")

CTRL = re.compile(r"[\x00-\x1f\x7f]")
def clean(v, n=128):
    if not isinstance(v, str): return ""
    return CTRL.sub("", v).strip()[:n]

def load(p):
    if not p.exists(): return set()
    with p.open("r", encoding="utf-8", errors="replace") as f:
        return {l.rstrip("\n") for l in f}

seen_u = load(ULIST)
seen_p = load(PLIST)

def append_unique(path, seen, val):
    if not val or val in seen: return False
    seen.add(val)
    with path.open("a", encoding="utf-8") as f:
        f.write(val + "\n")
        f.flush()
    return True

# backfill from beginning (dedupe handles re-runs)
def process_line(line):
    try:
        data = json.loads(line)
    except Exception:
        return
    ld = data.get("logdata") or {}
    u = clean(ld.get("USERNAME"))
    p = clean(ld.get("PASSWORD"))
    if append_unique(ULIST, seen_u, u):
        print(f"[user]  {u}", flush=True)
    if append_unique(PLIST, seen_p, p):
        print(f"[pass]  {p}", flush=True)

def open_log():
    f = open(LOG, "r", encoding="utf-8", errors="replace")
    f.seek(0)
    return f

logf = open_log()
st_prev = os.stat(LOG)

while True:
    line = logf.readline()
    if line:
        process_line(line)
        continue

    time.sleep(0.5)

    # detect rotation / truncation
    try:
        st = os.stat(LOG)
    except FileNotFoundError:
        continue
    if st.st_ino != st_prev.st_ino or st.st_size < logf.tell():
        logf.close()
        logf = open_log()
        st_prev = st
