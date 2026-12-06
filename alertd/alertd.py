#!/usr/bin/env python3
"""
opencanary-alertd — passive log-tailing Telegram alerter for the honeypot.

Reads ONLY data the honeypot already captured. Never fetches anything an
attacker referenced (URLs in User-Agents, fetch_url fields, etc). Never
executes attacker-supplied input. Outbound network use is limited to
api.telegram.org, to deliver alerts the operator (this VM's owner) asked
for.

Sources tailed (all world-readable, no special group needed):
  - /var/tmp/opencanary.log                (every OpenCanary sensor hit)
  - /var/log/honeypot/fakeshell-sessions.jsonl   (completed fakeshell sessions)
  - /var/log/honeypot/campaign-clusters.jsonl    (campaign_correlator.py output)

Config:  /etc/opencanary-alertd/config.json   (0600, telegram_bot_token + telegram_chat_id)
State:   /var/lib/opencanary-alertd/offsets.json  (per-file inode+offset, so a
          restart resumes rather than replaying history or missing events)
Log:     /var/log/opencanary-alertd/alertd.log
"""

import json
import os
import re
import sys
import time
import html
import sqlite3
import threading
import urllib.request
import urllib.error
import urllib.parse
from collections import defaultdict, deque

CONFIG_PATH = "/etc/opencanary-alertd/config.json"
STATE_PATH = "/var/lib/opencanary-alertd/offsets.json"
LOG_PATH = "/var/log/opencanary-alertd/alertd.log"
DB_PATH = "/var/lib/opencanary-alertd/alerts.db"

OPENCANARY_LOG = "/var/tmp/opencanary.log"
FAKESHELL_LOG = "/var/log/honeypot/fakeshell-sessions.jsonl"
CLUSTERS_LOG = "/var/log/honeypot/campaign-clusters.jsonl"

MEDIUM_DIGEST_INTERVAL_SEC = 15 * 60
HIGHCRIT_COLLAPSE_WINDOW_SEC = 10 * 60
FLUSH_CHECK_INTERVAL_SEC = 30
POLL_INTERVAL_SEC = 2
TG_POLL_INTERVAL_SEC = 3
PRUNE_INTERVAL_SEC = 6 * 60 * 60
ALERT_RETENTION_DAYS = 30
MAX_MEDIUM_RAW_PER_SENSOR = 50
MAX_MEDIUM_RAW_TOTAL = 200
MAX_TEXT_FIELD = 300
TELEGRAM_MAX_MSG = 4000

# --- OpenCanary logtype table (from opencanary/logger.py, confirmed Dec 3 2026) ---
LOGTYPE_NAMES = {
    1000: "BASE_BOOT", 1001: "BASE_MSG", 1002: "BASE_DEBUG", 1003: "BASE_ERROR",
    1004: "BASE_PING", 1005: "BASE_CONFIG_SAVE", 1006: "BASE_EXAMPLE",
    2000: "FTP_LOGIN_ATTEMPT", 2001: "FTP_AUTH_ATTEMPT_INITIATED",
    3000: "HTTP_GET", 3001: "HTTP_POST_LOGIN_ATTEMPT", 3002: "HTTP_UNIMPLEMENTED_METHOD",
    3003: "HTTP_REDIRECT",
    4000: "SSH_NEW_CONNECTION", 4001: "SSH_REMOTE_VERSION_SENT", 4002: "SSH_LOGIN_ATTEMPT",
    5000: "SMB_FILE_OPEN",
    5001: "PORT_SYN", 5002: "PORT_NMAPOS", 5003: "PORT_NMAPNULL", 5004: "PORT_NMAPXMAS",
    5005: "PORT_NMAPFIN",
    6001: "TELNET_LOGIN_ATTEMPT", 6002: "TELNET_CONNECTION_MADE",
    7001: "HTTPPROXY_LOGIN_ATTEMPT",
    8001: "MYSQL_LOGIN_ATTEMPT",
    9001: "MSSQL_LOGIN_SQLAUTH", 9002: "MSSQL_LOGIN_WINAUTH", 9003: "MYSQL_CONNECTION_MADE",
    10001: "TFTP",
    11001: "NTP_MONLIST",
    12001: "VNC",
    13001: "SNMP_CMD",
    14001: "RDP",
    15001: "SIP_REQUEST",
    16001: "GIT_CLONE_REQUEST",
    17001: "REDIS_COMMAND",
    18001: "TCP_BANNER_CONNECTION_MADE", 18002: "TCP_BANNER_KEEP_ALIVE_CONNECTION_MADE",
    18003: "TCP_BANNER_KEEP_ALIVE_SECRET_RECEIVED", 18004: "TCP_BANNER_KEEP_ALIVE_DATA_RECEIVED",
    19001: "LLMNR_QUERY_RESPONSE",
    20001: "MONGODB_LOGIN_ATTEMPT",
}

# Logtypes that are just connect/banner/scan noise -> never alerted individually.
LOW_LOGTYPES = {
    1000, 1001, 1002, 1004, 1005, 1006,
    4000, 4001,            # ssh connect / version banner
    5001, 5002, 5003, 5004, 5005,  # port scans
    6002,                   # telnet connection made (no creds yet)
    9003,                   # mysql connection made (no creds yet)
    18001, 18002,            # tcp banner connect / keepalive connect
    3000,                   # plain HTTP GET (mass scanner noise)
}
# Everything else real (login attempts, protocol commands, secrets received) -> MEDIUM.

def log(msg):
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n"
    try:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        with open(LOG_PATH, "a") as f:
            f.write(line)
    except Exception:
        pass
    sys.stderr.write(line)


def load_config():
    with open(CONFIG_PATH) as f:
        cfg = json.load(f)
    if not cfg.get("telegram_bot_token") or not cfg.get("telegram_chat_id"):
        raise RuntimeError("config.json missing telegram_bot_token / telegram_chat_id")
    return cfg


def load_state():
    try:
        with open(STATE_PATH) as f:
            return json.load(f)
    except Exception:
        return {}


_state_lock = threading.Lock()

def save_state(state):
    with _state_lock:
        os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
        tmp = STATE_PATH + ".tmp"
        with open(tmp, "w") as f:
            json.dump(state, f)
        os.replace(tmp, STATE_PATH)


def sanitize(text, maxlen=MAX_TEXT_FIELD):
    """Strip control chars and cap length. Attacker-controlled strings only
    ever reach Telegram through this. No parse_mode is used when sending,
    so no Markdown/HTML injection is possible either way; this is defense
    in depth plus making the message readable."""
    if text is None:
        return ""
    text = str(text)
    text = "".join(ch if ch.isprintable() or ch in "\n\t" else " " for ch in text)
    text = text.replace("\n", " ").strip()
    if len(text) > maxlen:
        text = text[:maxlen] + "...[truncated]"
    return text


def sanitize_block(text, maxlen):
    """Like sanitize(), but keeps newlines — used for the multi-line raw-log
    bodies sent back by /logs. Still strips non-printables and caps length,
    so an attacker-controlled field can't blow up or break a Telegram
    message (no parse_mode is set either way, so no markup injection)."""
    if text is None:
        return ""
    text = str(text)
    text = "".join(ch if ch.isprintable() or ch in "\n\t" else "" for ch in text)
    if len(text) > maxlen:
        text = text[:maxlen] + "\n...[truncated]"
    return text


# --- Alert ID store -----------------------------------------------------
# Every alert message sent to Telegram gets a short unique ID and the raw
# log data behind it is kept here so the operator can later ask the bot
# "/logs <alertID>" and get back exactly what triggered it. This is a local
# SQLite file under the daemon's own state dir (already in the systemd
# unit's ReadWritePaths) — nothing here is network-reachable except via the
# bot commands below, which only ever answer the configured chat_id.

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL,
            kind TEXT,
            severity TEXT,
            source_ip TEXT,
            summary TEXT,
            raw_log TEXT
        )
        """
    )
    conn.commit()
    return conn


_db_lock = threading.Lock()


def gen_alert_id(conn):
    """Reserves the next sequential alert ID (1, 2, 3, ...) by inserting a
    row with just a timestamp; store_alert() fills in the rest once the
    message text has been built around this ID. Plain incrementing integers
    aren't a security concern here (this isn't a secret or a capability,
    just a lookup key the operator types back at the bot), and they're far
    easier to type on a phone than a random hex string. AUTOINCREMENT keeps
    IDs from being reused even after old rows are pruned."""
    with _db_lock:
        cur = conn.execute("INSERT INTO alerts (ts) VALUES (?)", (time.time(),))
        conn.commit()
        return cur.lastrowid


def store_alert(conn, alert_id, kind, severity, source_ip, summary, raw_log):
    with _db_lock:
        conn.execute(
            "UPDATE alerts SET kind=?, severity=?, source_ip=?, summary=?, raw_log=? "
            "WHERE alert_id=?",
            (kind, severity, source_ip, summary, raw_log, alert_id),
        )
        conn.commit()


def get_alert(conn, alert_id):
    with _db_lock:
        cur = conn.execute(
            "SELECT ts, kind, severity, source_ip, summary, raw_log "
            "FROM alerts WHERE alert_id=?",
            (alert_id,),
        )
        return cur.fetchone()


def prune_old_alerts(conn):
    cutoff = time.time() - ALERT_RETENTION_DAYS * 86400
    with _db_lock:
        conn.execute("DELETE FROM alerts WHERE ts < ?", (cutoff,))
        conn.commit()


def format_alert_reply(alert_id, row):
    ts, kind, severity, source_ip, summary, raw_log = row
    when = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))
    header = (
        f"Alert {alert_id} [{kind}/{severity}]\n"
        f"time: {when}\n"
        f"source_ip: {source_ip or 'n/a'}\n"
        f"summary: {sanitize(summary, 300)}\n"
        f"--- logs ---\n"
    )
    body = sanitize_block(raw_log, max(0, TELEGRAM_MAX_MSG - len(header) - 50))
    return header + body


LOGS_CMD_RE = re.compile(r'^/logs(?:@\w+)?(?:\s+(\d+))?\s*$')


def handle_telegram_commands(tg, conn, cfg, state):
    """Short-polls getUpdates for new messages in the configured chat and
    answers /logs <alertID>. Ignores every other chat_id (the token could
    in principle be messaged by anyone who learns it; this daemon only
    ever acts on the one chat_id it was configured with) and any text that
    isn't the /logs command."""
    offset = state.get("_tg_update_offset")
    try:
        updates = tg.get_updates(offset)
    except Exception as e:
        log(f"get_updates failed: {e}")
        return
    for upd in updates:
        update_id = upd.get("update_id")
        if update_id is not None:
            state["_tg_update_offset"] = update_id + 1
        msg = upd.get("message") or upd.get("edited_message")
        if not msg:
            continue
        chat = msg.get("chat", {})
        if str(chat.get("id")) != str(cfg["telegram_chat_id"]):
            continue
        text = (msg.get("text") or "").strip()
        m = LOGS_CMD_RE.match(text)
        if not m:
            continue
        raw_id = m.group(1)
        if not raw_id:
            tg.send("Usage: /logs <alertID>")
            continue
        alert_id = int(raw_id)  # regex already restricts raw_id to \d+
        try:
            row = get_alert(conn, alert_id)
        except Exception as e:
            log(f"get_alert failed for {alert_id}: {e}")
            row = None
        if row is None:
            tg.send(f"No alert found with ID {alert_id}.")
            continue
        try:
            reply = format_alert_reply(alert_id, row)
        except Exception as e:
            log(f"error formatting /logs reply for {alert_id}: {e}")
            reply = f"Error retrieving logs for alert {alert_id}."
        tg.send(reply)


class Telegram:
    def __init__(self, token, chat_id):
        self.base = f"https://api.telegram.org/bot{token}"
        self.chat_id = chat_id

    def send(self, text):
        text = text[:TELEGRAM_MAX_MSG]
        payload = json.dumps({"chat_id": self.chat_id, "text": text}).encode()
        req = urllib.request.Request(
            f"{self.base}/sendMessage", data=payload, headers={"Content-Type": "application/json"}
        )
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    resp.read()
                return True
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as e:
                log(f"telegram send failed (attempt {attempt+1}/3): {e}")
                time.sleep(2 * (attempt + 1))
        return False

    def get_updates(self, offset=None, timeout=0):
        """Short poll (default timeout=0, non-blocking) for new incoming
        messages. offset is the next update_id to acknowledge -- passing the
        last seen update_id + 1 tells Telegram it can drop everything before
        it, which is how we avoid re-processing the same /logs command.

        Retries up to 3x with backoff on OSError (covers URLError/HTTPError
        wrapped by urlopen AND a raw ConnectionResetError/TimeoutError from
        http.client during response-read, which urlopen does NOT wrap)."""
        params = {"timeout": timeout}
        if offset is not None:
            params["offset"] = offset
        qs = urllib.parse.urlencode(params)
        req = urllib.request.Request(f"{self.base}/getUpdates?{qs}")
        last_exc = None
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    data = json.loads(resp.read().decode())
                if not data.get("ok"):
                    return []
                return data.get("result", [])
            except OSError as e:
                last_exc = e
                log(f"telegram get_updates failed (attempt {attempt+1}/3): {e}")
                time.sleep(2 * (attempt + 1))
        raise last_exc


class FileTailer:
    """Tails a file, resuming from saved (inode, offset) state. Handles both
    copytruncate (size shrinks, inode unchanged) and rename-based rotation
    (inode changes)."""

    def __init__(self, path, state, state_key, on_line):
        self.path = path
        self.state = state
        self.state_key = state_key
        self.on_line = on_line
        self.inode = None
        self.offset = 0
        self._restore()

    def _restore(self):
        saved = self.state.get(self.state_key)
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return
        if saved and saved.get("inode") == st.st_ino:
            self.inode = st.st_ino
            self.offset = min(saved.get("offset", 0), st.st_size)
        else:
            # First run or rotated while we were down: start at EOF, don't replay history.
            self.inode = st.st_ino
            self.offset = st.st_size

    def poll(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return
        if self.inode is None:
            self.inode = st.st_ino
            self.offset = 0
        if st.st_ino != self.inode:
            # rotated (rename-based): new file, read from start
            self.inode = st.st_ino
            self.offset = 0
        elif st.st_size < self.offset:
            # copytruncate: same inode, file got smaller
            self.offset = 0

        if st.st_size <= self.offset:
            return

        with open(self.path, "r", errors="replace") as f:
            f.seek(self.offset)
            # NOTE: must use f.readline() in a while loop here, not "for line in f:".
            # The for-loop iterator protocol uses an internal read-ahead buffer that
            # disables f.tell() (raises "OSError: telling position disabled by next()
            # call"). readline() does not engage that buffering, so tell() stays valid.
            while True:
                raw_line = f.readline()
                if not raw_line or not raw_line.endswith("\n"):
                    # EOF, or a partial line at EOF: don't advance past it.
                    break
                try:
                    self.on_line(raw_line.strip())
                except Exception as e:
                    log(f"error handling line from {self.path}: {e}")
                self.offset = f.tell()
        self.state[self.state_key] = {"inode": self.inode, "offset": self.offset}


class AlertBuckets:
    """Collapses repeat HIGH/CRITICAL events per (severity, source_ip) into
    one immediate alert + a trailing '+N more' count; batches MEDIUM into a
    periodic digest."""

    def __init__(self, tg, conn):
        self.tg = tg
        self.conn = conn
        self.lock = threading.Lock()
        self.highcrit_seen = {}      # (severity, ip) -> {"first_sent": ts, "count": n, "orig_id": str}
        self.medium_counts = defaultdict(int)   # (sensor_name) -> count
        self.medium_ips = defaultdict(set)      # (sensor_name) -> set(ip)
        self.medium_raw = defaultdict(list)     # (sensor_name) -> [(ip, raw_line), ...] bounded
        self.medium_window_start = time.time()
        self.cluster_seen_signals = set()  # loaded from disk-backed state separately

    def fire_highcrit(self, severity, ip, text, alert_id):
        key = (severity, ip)
        with self.lock:
            entry = self.highcrit_seen.get(key)
            now = time.time()
            if entry is None or now - entry["first_sent"] > HIGHCRIT_COLLAPSE_WINDOW_SEC:
                self.highcrit_seen[key] = {"first_sent": now, "count": 1, "orig_id": alert_id}
                send_now = True
            else:
                entry["count"] += 1
                send_now = False
        if send_now:
            self.tg.send(text)

    def add_medium(self, sensor_name, ip, raw_line=None):
        with self.lock:
            self.medium_counts[sensor_name] += 1
            self.medium_ips[sensor_name].add(ip)
            if raw_line is not None and len(self.medium_raw[sensor_name]) < MAX_MEDIUM_RAW_PER_SENSOR:
                self.medium_raw[sensor_name].append((ip, raw_line))

    def flush_if_due(self):
        now = time.time()
        with self.lock:
            # expire stale highcrit collapse windows, emitting a "+N more" summary
            expired = []
            for key, entry in list(self.highcrit_seen.items()):
                if now - entry["first_sent"] > HIGHCRIT_COLLAPSE_WINDOW_SEC:
                    expired.append(key)
                    if entry["count"] > 1:
                        sev, ip = key
                        summary_id = gen_alert_id(self.conn)
                        repeats = entry["count"] - 1
                        expired_text = (
                            f"[{sev}] {ip}: +{repeats} more similar event(s) "
                            f"in the last {HIGHCRIT_COLLAPSE_WINDOW_SEC//60}m "
                            f"(original: /logs {entry['orig_id']})\n"
                            f"Alert ID: {summary_id}"
                        )
                        raw_log = json.dumps({
                            "collapsed_repeats": repeats,
                            "original_alert_id": entry["orig_id"],
                            "window_sec": HIGHCRIT_COLLAPSE_WINDOW_SEC,
                        }, indent=2)
                        store_alert(self.conn, summary_id, "COLLAPSE_SUMMARY", sev, ip,
                                    f"{repeats} collapsed repeat(s) of {entry['orig_id']}", raw_log)
                        threading.Thread(target=self.tg.send, args=(expired_text,), daemon=True).start()
            for key in expired:
                del self.highcrit_seen[key]

            if now - self.medium_window_start >= MEDIUM_DIGEST_INTERVAL_SEC:
                if self.medium_counts:
                    lines = [f"[MEDIUM digest] last {MEDIUM_DIGEST_INTERVAL_SEC//60}m:"]
                    total = 0
                    for sensor, count in sorted(self.medium_counts.items(), key=lambda x: -x[1]):
                        total += count
                        lines.append(f"  {sensor}: {count} hit(s), {len(self.medium_ips[sensor])} unique IP(s)")
                    lines.insert(1, f"  total: {total} across {len(self.medium_counts)} sensor(s)")
                    digest_id = gen_alert_id(self.conn)
                    lines.append(f"Alert ID: {digest_id}")
                    text = "\n".join(lines)

                    raw_sample = []
                    for sensor, items in self.medium_raw.items():
                        for ip, raw in items:
                            raw_sample.append({"sensor": sensor, "ip": ip, "raw": raw})
                    truncated = len(raw_sample) > MAX_MEDIUM_RAW_TOTAL
                    raw_sample = raw_sample[:MAX_MEDIUM_RAW_TOTAL]
                    raw_log = json.dumps({
                        "total_hits": total,
                        "sample_count": len(raw_sample),
                        "sample_truncated": truncated,
                        "items": raw_sample,
                    }, indent=2, default=str)
                    store_alert(self.conn, digest_id, "MEDIUM_DIGEST", "MEDIUM", None,
                                f"{total} hit(s) across {len(self.medium_counts)} sensor(s)", raw_log)
                    threading.Thread(target=self.tg.send, args=(text,), daemon=True).start()
                self.medium_counts = defaultdict(int)
                self.medium_ips = defaultdict(set)
                self.medium_raw = defaultdict(list)
                self.medium_window_start = now


def handle_opencanary_line(raw, buckets):
    try:
        rec = json.loads(raw)
    except json.JSONDecodeError:
        return
    logtype = rec.get("logtype")
    if logtype in LOW_LOGTYPES:
        return
    name = LOGTYPE_NAMES.get(logtype, f"UNKNOWN_{logtype}")
    ip = sanitize(rec.get("src_host", "?"), 64)
    port = rec.get("dst_port", "?")
    buckets.add_medium(f"{name}:{port}", ip, raw)


def handle_fakeshell_line(raw, buckets, conn):
    try:
        rec = json.loads(raw)
    except json.JSONDecodeError:
        return
    ip = sanitize(rec.get("source_ip", "?"), 64)
    score = rec.get("interest_score", 0) or 0
    lateral = bool(rec.get("high_signal_lateral_movement"))
    tripwire = bool(rec.get("llm_tripwire_triggered"))
    reasons = rec.get("interest_reasons") or []
    n_cmds = len(rec.get("commands") or [])
    reasons_text = sanitize("; ".join(reasons), 200)
    raw_log = json.dumps(rec, indent=2, default=str)

    if lateral or tripwire:
        severity = "CRITICAL"
        flag = "LATERAL MOVEMENT" if lateral else "LLM-AGENT TRIPWIRE"
        alert_id = gen_alert_id(conn)
        text = (
            f"[CRITICAL] fakeshell session from {ip} — {flag}\n"
            f"commands: {n_cmds}, interest_score: {score}\n"
            f"reasons: {reasons_text}\n"
            f"Alert ID: {alert_id}"
        )
        store_alert(conn, alert_id, "FAKESHELL", "CRITICAL", ip,
                    f"fakeshell CRITICAL ({flag}) from {ip}, {n_cmds} cmd(s), score {score}", raw_log)
        buckets.fire_highcrit(severity, ip, text, alert_id)
    elif score >= 15:
        alert_id = gen_alert_id(conn)
        text = (
            f"[HIGH] fakeshell session from {ip} — interest_score {score}\n"
            f"commands: {n_cmds}\n"
            f"reasons: {reasons_text}\n"
            f"Alert ID: {alert_id}"
        )
        store_alert(conn, alert_id, "FAKESHELL", "HIGH", ip,
                    f"fakeshell HIGH from {ip}, {n_cmds} cmd(s), score {score}", raw_log)
        buckets.fire_highcrit("HIGH", ip, text, alert_id)
    elif n_cmds > 0:
        buckets.add_medium("fakeshell_session", ip, raw_log)
    # score 0 with 0 commands (connect-and-drop) -> not alerted at all


def handle_cluster_line(raw, buckets, cluster_state, conn):
    try:
        rec = json.loads(raw)
    except json.JSONDecodeError:
        return
    if not rec.get("new_cluster"):
        return  # membership growth of an already-known cluster; not re-alerted
    signal_type = sanitize(rec.get("signal_type", "?"), 64)
    signal_value = sanitize(rec.get("signal_value", ""), 200)
    ip_count = rec.get("ip_count", 0)
    sample_ips_list = (rec.get("source_ips") or [])[:5]
    sample_ips = ", ".join(sample_ips_list)
    alert_id = gen_alert_id(conn)
    text = (
        f"[MEDIUM] new campaign cluster — {signal_type}\n"
        f"signature: {signal_value}\n"
        f"{ip_count} source IP(s), e.g. {sample_ips}\n"
        f"Alert ID: {alert_id}"
    )
    raw_log = json.dumps(rec, indent=2, default=str)
    store_alert(conn, alert_id, "CLUSTER", "MEDIUM", sample_ips_list[0] if sample_ips_list else None,
                f"new cluster {signal_type}: {signal_value}", raw_log)
    threading.Thread(target=cluster_state["tg"].send, args=(text,), daemon=True).start()


def main():
    cfg = load_config()
    tg = Telegram(cfg["telegram_bot_token"], cfg["telegram_chat_id"])
    state = load_state()
    conn = init_db()
    buckets = AlertBuckets(tg, conn)
    cluster_state = {"tg": tg}

    oc_tailer = FileTailer(OPENCANARY_LOG, state, "opencanary_log",
                            lambda line: handle_opencanary_line(line, buckets))
    fs_tailer = FileTailer(FAKESHELL_LOG, state, "fakeshell_log",
                            lambda line: handle_fakeshell_line(line, buckets, conn))
    cl_tailer = FileTailer(CLUSTERS_LOG, state, "clusters_log",
                            lambda line: handle_cluster_line(line, buckets, cluster_state, conn))

    log("opencanary-alertd starting up")
    tg.send("[opencanary-alertd] started — alerting is live. Use /logs <alertID> to fetch the logs behind any alert.")

    last_flush_check = 0
    last_state_save = 0
    last_tg_poll = 0
    last_prune = 0
    try:
        while True:
            oc_tailer.poll()
            fs_tailer.poll()
            cl_tailer.poll()

            now = time.time()
            if now - last_flush_check >= FLUSH_CHECK_INTERVAL_SEC:
                buckets.flush_if_due()
                last_flush_check = now
            if now - last_tg_poll >= TG_POLL_INTERVAL_SEC:
                handle_telegram_commands(tg, conn, cfg, state)
                last_tg_poll = now
            if now - last_prune >= PRUNE_INTERVAL_SEC:
                try:
                    prune_old_alerts(conn)
                except Exception as e:
                    log(f"prune_old_alerts failed: {e}")
                last_prune = now
            if now - last_state_save >= 10:
                save_state(state)
                last_state_save = now

            time.sleep(POLL_INTERVAL_SEC)
    except KeyboardInterrupt:
        pass
    finally:
        save_state(state)
        conn.close()
        log("opencanary-alertd shutting down")


if __name__ == "__main__":
    main()
