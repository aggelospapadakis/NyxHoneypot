#!/usr/bin/env python3
"""Low-interaction HTTP/HTTPS honeypot. Standard library only.

Safety rules for this file:
 - request data is only parsed, matched and written as ASCII-escaped JSON
 - it never reaches a shell, eval, a file name, a response or an outbound connection
 - every buffer, timer, queue and file has a hard upper bound
"""
import argparse, asyncio, base64, hashlib, json, os, re, secrets, signal, ssl, string, sys, time, uuid
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import unquote_plus

MAX_HEAD = 16 * 1024      # request line + headers
MAX_BODY = 64 * 1024      # bytes of body kept
MAX_CONNS, MAX_PER_IP = 500, 12
TARPIT_SLOTS, TARPIT_PER_IP = 300, 8   # kept below the limits above so new requests still get in
TARPIT_EVERY = 8                       # seconds between drips
TARPIT_MAX = 900                       # longest one connection is held
DEADLINE = 15             # seconds for a whole request
PER_IP_PER_MIN = 240      # logged events per source per minute
LOG_BYTES, LOG_KEEP = 50 * 1024 * 1024, 10   # at most about 550 MB on disk

# --- engagement additions: capped state, never fed from request content ---
MAX_UPLOADS = 4000                      # cap on fake "uploaded file" memory
UPLOAD_PATH = re.compile(r"\.(?:php|jsp|asp|aspx|cgi)$", re.I)
HEAT_PER_TAG = 3                        # suspicion added per tarpit-worthy request
HEAT_EVERY_CAP, HEAT_LONGEST_CAP = 45, 1800   # hard ceilings so heat can't be used to exhaust us
UPLOAD_OK_BODY = b"ok"

RULES = [(name, re.compile(rx, re.I)) for name, rx in (
    # passwords that exist only inside our bait files: seeing one means the bait was read and used.
    # Matches nothing until apply_bait() fills in this install's own values (see "Bait" below).
    ("bait-reuse", r"(?!)"),
    ("log4shell", r"\$\{(?:jndi|\$\{|lower:|upper:|env:|::-)"),
    ("sqli", r"\bunion\b[\s/*+()]{1,20}(?:all[\s/*+]{1,20})?select\b|\b(?:or|and)\b\s{1,5}['\"]?\d{1,8}['\"]?\s{0,5}=\s{0,5}['\"]?\d|\bsleep\(\d|\bbenchmark\(|information_schema|\bwaitfor\s{1,5}delay\b"),
    ("xss", r"<script|javascript:|\bon(?:error|load|mouseover)\s{0,5}=|<svg[\s/]|<img[\s/][^>]{0,100}onerror"),
    ("path-traversal", r"\.\.[/\\]|/etc/(?:passwd|shadow)|\bwin\.ini\b|php://filter"),
    ("command-injection", r"(?:[;|&`\n]|\$\()\s{0,5}(?:wget|curl|chmod|busybox|bash|sh|nc|id|uname|cat|rm|powershell)\b(?![=\-\[])|/bin/(?:ba)?sh\b"),
    ("code-injection", r"<\?php|\beval\(|base64_decode\(|\bsystem\(|\bassert\(|allow_url_include|auto_prepend_file|Runtime\.getRuntime"),
    ("template-injection", r"\{\{[^{}]{0,80}[*|_.][^{}]{0,80}\}\}|\$\{\d{1,6}\*\d{1,6}\}|%\{[#(]"),
    ("ssrf", r"169\.254\.169\.254|metadata\.google\.internal|(?:url|uri|target|dest)=(?:https?|file|gopher|dict)(?::|%3a)"),
    ("xxe", r"<!ENTITY|<!DOCTYPE[^>]{0,200}SYSTEM"),
    ("secret-probe", r"/\.(?:env|git|aws|ssh|svn|DS_Store)|wp-config|/actuator|/server-status|phpinfo|\.(?:sql|bak|old)(?:[?\s]|$)"),
    ("wordpress", r"/wp-(?:login|admin|content|includes|json)|/xmlrpc\.php"),
    ("admin-panel", r"/phpmyadmin|/pma\b|/manager/html|/admin\b|/solr\b|/boaform|/cgi-bin/|/hudson|/jenkins"),
    ("iot-exploit", r"/GponForm|/HNAP1|/boaform|/goform/|/picsdesc\.xml|/SDK/webLanguage"),
    # matches a hit on the fakeshell honeytoken beacon callback (see fakeshell/filesystem.py
    # plant_beacon_files) - a bait deploy.sh taken off the box and run (or even just curled)
    # elsewhere phones home here with its session token.
    ("honeytoken-callback", r"/api/v1/beacon\?.*\bt=[0-9a-f]{20}\b"),
)]
SCANNERS = re.compile(r"zgrab|masscan|nmap|nuclei|sqlmap|nikto|gobuster|dirbuster|ffuf|wpscan|censys|shodan|expanse|internet-?measurement|python-requests|go-http-client|libwww|curl/|wget/", re.I)


def classify(method, target, headers, body):
    # each field is matched on its own: joining them made "newline + curl/8.0" look like a shell command
    fields, budget = [], 24576
    for part in (target, body[:8192].decode("latin-1"), *(v for _, v in headers)):
        part = part[:budget]
        budget -= len(part)
        if part:
            fields.append(part)
    fields += [unquote_plus(unquote_plus(f)) for f in fields]     # single and double URL encoding
    tags = [name for name, rx in RULES if any(rx.search(f) for f in fields)]
    if method == "CONNECT" or target.lower().startswith(("http://", "https://")):
        tags.append("proxy-abuse")
    if any(k.lower() == "user-agent" and SCANNERS.search(v) for k, v in headers):
        tags.append("scanner-tool")
    return tags


# Fixed pages. Nothing from the request is ever copied into a response.
def page(title, inner):
    return f"<!DOCTYPE html><html><head><title>{title}</title></head><body>{inner}</body></html>".encode()


def login(title, action, user="username", pw="password"):
    return page(title, f'<h2>{title}</h2><form method="post" action="{action}"><input name="{user}" placeholder="User">'
                       f'<input name="{pw}" type="password" placeholder="Password"><button>Log in</button></form>')


LURES = (  # (path pattern, status, content type, body). All secrets here are made up.
    (r"/\.env(?:\.\w{1,12})?$", 200, "text/plain", b"APP_ENV=production\nAPP_DEBUG=true\nDB_HOST=127.0.0.1\nDB_USERNAME=app\nDB_PASSWORD=@@DB_PASSWORD@@\nADMIN_URL=/login\nADMIN_USER=svc-backup\nADMIN_PASSWORD=@@ADMIN_PASSWORD@@\n"),
    (r"/\.git/config$", 200, "text/plain", b"[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://git.example.invalid/internal/portal.git\n"),
    (r"/\.git/HEAD$", 200, "text/plain", b"ref: refs/heads/master\n"),
    (r"/robots\.txt$", 200, "text/plain", b"User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /phpmyadmin/\nDisallow: /.env\nDisallow: /jenkins/\nSitemap: /sitemap.xml\n"),
    (r"/wp-(?:login\.php|admin)", 200, "text/html", login("Log In - WordPress", "/wp-login.php", "log", "pwd")),
    (r"/xmlrpc\.php$", 200, "text/plain", b"XML-RPC server accepts POST requests only.\n"),
    (r"/(?:phpmyadmin|pma)", 200, "text/html", login("phpMyAdmin", "/phpmyadmin/index.php", "pma_username", "pma_password")),
    (r"/manager/html", 401, "text/html", page("401 Unauthorized", "<h1>401 Unauthorized</h1>")),
    (r"/actuator/?$", 200, "application/json", b'{"_links":{"env":{"href":"/actuator/env"},"health":{"href":"/actuator/health"}}}'),
    (r"/actuator/health", 200, "application/json", b'{"status":"UP"}'),
    (r"/backup/?$", 200, "text/html", page("Index of /backup", '<h1>Index of /backup</h1><a href="db.sql">db.sql</a>')),
    (r"^/(?:admin|login)?(?:/|\.php)?$", 200, "text/html", login("Sign in", "/login")),
    (r"/api(?:/|$)", 401, "application/json", b'{"error":"authentication required"}'),
)
LURES = (
    (r"/sitemap\.xml$", 200, "application/xml", b'<?xml version="1.0" encoding="UTF-8"?><urlset><url><loc>/login</loc></url><url><loc>/admin/</loc></url><url><loc>/wp-login.php</loc></url><url><loc>/phpmyadmin/</loc></url><url><loc>/jenkins/login</loc></url><url><loc>/manager/html</loc></url><url><loc>/backup/</loc></url><url><loc>/api/v1/users</loc></url><url><loc>/config.json</loc></url></urlset>'),
    (r"/jenkins(?:/login)?/?$", 200, "text/html", login("Sign in [Jenkins]", "/jenkins/j_spring_security_check", "j_username", "j_password")),
    (r"^/(?:index\.html?)?$", 200, "text/html", page("Admin Portal", '<h2>Admin Portal</h2><ul><li><a href="/login">Sign in</a></li><li><a href="/jenkins/login">Build server</a></li><li><a href="/phpmyadmin/">Database</a></li><li><a href="/backup/">Backups</a></li></ul>')),
    (r"/\.aws/credentials$", 200, "text/plain", b"[default]\naws_access_key_id = backup-sync\naws_secret_access_key = @@AWS_SECRET@@\n"),
    (r"/config\.(?:json|yml|yaml)$", 200, "application/json", b'{"db":{"host":"127.0.0.1","user":"app","password":"@@DB_PASSWORD@@"},"debug":true}'),
    (r"/(?:phpinfo|info)\.php$", 200, "text/html", page("phpinfo()", "<h1>PHP Version 7.4.3</h1><table><tr><td>allow_url_include</td><td>On</td></tr></table>")),
    (r"/vendor/phpunit/", 200, "text/html", b""),
    (r"/(?:console|solr)/?$", 200, "text/html", login("Console", "/login")),
    (r"/(?:login|boaform/admin/formLogin|cgi-bin/luci)", 200, "text/html", login("Router Login", "/login")),
) + LURES
# Quiet 200 for the fakeshell honeytoken beacon callback itself, so a hit looks
# like an uneventful health-check endpoint rather than erroring out and tipping
# off whatever ran the exfiltrated deploy.sh. Detection happens via the
# "honeytoken-callback" RULES entry above, which still sees and tags the request.
LURES = ((r"^/api/v1/beacon(?:$|\?)", 200, "application/json", b'{"ok":true}'),) + LURES
LURES = tuple((re.compile(rx, re.I), s, c, b) for rx, s, c, b in LURES)


# --- Bait: per-install passwords for the lures above ---
# The bait passwords are generated once per install (--write-bait, run by the
# Docker entrypoint) and kept next to the certificate. They must never be fixed
# in this file: the source is public, so a fixed value would identify every
# install from one request for /.env, and anyone could "reuse" it from here.
# The file is written and read only by this code and the operator, never from
# request content.
BAIT_FILE = "/etc/webtrap/bait.json"
BAIT_KEYS = ("db_password", "admin_password", "aws_secret")
BAIT_TOKENS = {"db_password": b"@@DB_PASSWORD@@", "admin_password": b"@@ADMIN_PASSWORD@@",
               "aws_secret": b"@@AWS_SECRET@@"}
BAIT_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{7,63}")
_BAIT_WORDS = (
    "amber", "anchor", "arbor", "aspen", "atlas", "basalt", "beacon", "birch", "bluff", "breeze",
    "brook", "canyon", "cedar", "cinder", "cobalt", "comet", "copper", "coral", "crest", "delta",
    "dune", "ember", "falcon", "fern", "ferry", "fjord", "flint", "forge", "frost", "garnet",
    "glacier", "granite", "grove", "harbor", "hazel", "heron", "indigo", "island", "jasper", "juniper",
    "lantern", "larch", "ledger", "lotus", "maple", "marble", "meadow", "mesa", "mist", "nectar",
    "nova", "oasis", "onyx", "orbit", "orchid", "pebble", "pine", "prairie", "quartz", "raven",
    "reef", "ridge", "river", "saffron", "sierra", "slate", "spruce", "summit", "tundra", "valley",
    "willow", "zephyr",
)


def new_bait():
    """Three distinct passwords in a human-looking style, e.g. "Kd4-ferry-quartz-37"."""
    def one():
        return (f"{secrets.choice(string.ascii_uppercase)}{secrets.choice(string.ascii_lowercase)}"
                f"{secrets.randbelow(10)}-{secrets.choice(_BAIT_WORDS)}-{secrets.choice(_BAIT_WORDS)}"
                f"-{10 + secrets.randbelow(90)}")
    values = set()
    while len(values) < len(BAIT_KEYS):
        values.add(one())
    return dict(zip(BAIT_KEYS, values))


def load_bait(path):
    """Raises OSError if the file is missing, ValueError if it is not a valid bait file."""
    with open(path, encoding="ascii") as f:
        data = json.load(f)
    if not isinstance(data, dict) or not all(isinstance(data.get(k), str) and BAIT_VALUE.fullmatch(data[k])
                                             for k in BAIT_KEYS):
        raise ValueError(f"{path}: expected {', '.join(BAIT_KEYS)} as 8-64 letters, digits or dashes")
    if len({data[k] for k in BAIT_KEYS}) != len(BAIT_KEYS):
        raise ValueError(f"{path}: the bait values must all differ")
    return {k: data[k] for k in BAIT_KEYS}


def write_bait(path):
    """Create the bait file once. Returns False (and changes nothing) if it already exists."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    except FileExistsError:
        return False
    with os.fdopen(fd, "w", encoding="ascii") as f:
        json.dump(new_bait(), f, indent=2)
        f.write("\n")
    return True


def apply_bait(bait):
    """Put this install's values into the lures and the bait-reuse rule."""
    global LURES, RULES

    def fill(body):
        for key, token in BAIT_TOKENS.items():
            body = body.replace(token, bait[key].encode("ascii"))
        return body
    LURES = tuple((rx, s, c, fill(b)) for rx, s, c, b in LURES)
    reuse = re.compile("|".join(re.escape(bait[k]) for k in BAIT_KEYS), re.I)
    RULES = [(name, reuse if name == "bait-reuse" else rx) for name, rx in RULES]

# --- error variety: fixed variants only, nothing request-derived goes in any of these ---
NOT_FOUND_VARIANTS = (
    page("404 Not Found", "<h1>Not Found</h1><p>The requested URL was not found on this server.</p>"),
    page("404 Not Found", "<h1>404</h1><p>Nothing matches this address.</p>"),
    b'{"status":404,"error":"not_found"}',
)
NOT_FOUND = NOT_FOUND_VARIANTS[0]   # kept as a fallback constant for any other caller
REASON = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 500: "Internal Server Error"}
PHP_PATH_RX = re.compile(r"\.php$", re.I)
NODE_PATH_RX = re.compile(r"^/api/|\.json$", re.I)
PHP_ERR = "Fatal error: Uncaught Error: Call to undefined function mysql_connect() in /var/www/html/db.php:{l}\nStack trace:\n#0 /var/www/html/index.php({l2}): include()\n#1 {{main}}\n  thrown in /var/www/html/db.php on line {l}\n"
NODE_ERR = "Error: ENOENT: no such file or directory, open '/app/config/default.json'\n    at Object.openSync (node:fs:{l}:3)\n    at Server.<anonymous> (/app/server.js:{l}:20)\n"


def pick_not_found(ip, path=""):
    """Deterministic-per-source, varies across sources/minutes. Never built from request content."""
    m = int(time.time() // 60)
    if PHP_PATH_RX.search(path):
        l, l2 = 40 + hash((ip, m, 1)) % 280, 40 + hash((ip, m, 2)) % 280
        return 500, "text/html", PHP_ERR.format(l=l, l2=l2).encode()
    if NODE_PATH_RX.search(path):
        l, l2 = 40 + hash((ip, m, 1)) % 280, 40 + hash((ip, m, 2)) % 280
        return 500, "text/plain", NODE_ERR.format(l=l, l2=l2).encode()
    idx = hash((ip, m)) % len(NOT_FOUND_VARIANTS)
    body = NOT_FOUND_VARIANTS[idx]
    ctype = "application/json" if body.startswith(b'{') else "text/html"
    return 404, ctype, body


# requests worth holding on to: login attempts, bulk downloads and exploit attempts
TARPIT_PATH = re.compile(r"\.(?:sql|zip|tar|gz|tgz|bak|7z|rar)$|/(?:dump|backup)/.", re.I)
TARPIT_TAGS = {"log4shell", "sqli", "path-traversal", "command-injection", "code-injection", "template-injection",
               "ssrf", "xxe", "iot-exploit"}


def wants_tarpit(method, target, tags):
    return method == "POST" or bool(TARPIT_PATH.search(target.split("?", 1)[0][:512])) or bool(TARPIT_TAGS & set(tags))


def drip_line():
    return f"INSERT INTO sessions VALUES ('{secrets.token_hex(12)}');\n".encode()


def chunk(data):
    return b"%x\r\n%s\r\n" % (len(data), data)


TARPIT_HEAD = (b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Type: text/plain\r\n"
               b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n")


ACME_PREFIX = "/.well-known/acme-challenge/"


def acme_reply(directory, method, target):
    """Answer a certificate check. The request is only compared with names already on disk."""
    if not directory or method != "GET" or not target.startswith(ACME_PREFIX):
        return None
    wanted = target[len(ACME_PREFIX):]
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                if entry.name == wanted and entry.is_file(follow_symlinks=False):
                    with open(os.open(entry.path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
                        body = f.read(1024)
                    return (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body)) + body
    except OSError:
        pass
    return None


def respond(method, target, ip=None, uploaded=None):
    """uploaded: the Trap instance's fake-upload set (or None). Only path+method are ever stored
    in it - never request bodies or headers - so nothing attacker-controlled is replayed back."""
    path = target.split("?", 1)[0][:512]
    status, ctype, body = 404, "text/html", None
    if method == "CONNECT" or path.lower().startswith(("http://", "https://")):
        status, body = 405, page("405", "<h1>Method Not Allowed</h1>")
        ctype = "text/html"
    else:
        for rx, s, c, b in LURES:
            if rx.search(path):
                status, ctype, body = s, c, b
                break
        if method == "POST" and status == 200:          # every login attempt fails
            status, ctype, body = 401, "text/html", page("Login failed", "<p>Invalid username or password.</p>")
        elif status == 404 and uploaded is not None:
            # fake persistence: a prior "upload" to this exact path makes it "exist" now
            if method == "GET" and (ip, path) in uploaded:
                status, ctype, body = 200, "text/plain", UPLOAD_OK_BODY
            elif method == "POST" and UPLOAD_PATH.search(path):
                if len(uploaded) < MAX_UPLOADS:
                    uploaded.add((ip, path))
                status, ctype, body = 200, "text/plain", UPLOAD_OK_BODY
    if body is None:   # generic 404 - vary it, but never from request content
        status, ctype, body = pick_not_found(ip, path)
    extra = 'WWW-Authenticate: Basic realm="Tomcat Manager Application"\r\n' if status == 401 and "/manager" in path else ""
    if path.lower().startswith("/jenkins"):
        extra += "X-Jenkins: 2.426.1\r\n"
    head = (f"HTTP/1.1 {status} {REASON[status]}\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Type: {ctype}; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n{extra}Connection: close\r\n\r\n").encode()
    return status, head + (b"" if method == "HEAD" else body)


class Log:
    """Size-capped JSON lines. File names are fixed by the operator."""

    def __init__(self, path, max_bytes=LOG_BYTES, keep=LOG_KEEP):
        self.path, self.max, self.keep, self.f = path, max_bytes, keep, None
        self.open()

    def open(self):
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o640)
        self.f = os.fdopen(fd, "ab", buffering=0)
        self.size = os.fstat(fd).st_size

    def write(self, event):
        line = (json.dumps(event, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")
        try:
            if self.f is None:
                self.open()
            if self.size + len(line) > self.max:
                self.f.close()
                self.f = None
                for i in range(self.keep - 1, 0, -1):
                    if os.path.exists(f"{self.path}.{i}"):
                        os.replace(f"{self.path}.{i}", f"{self.path}.{i + 1}")
                os.replace(self.path, f"{self.path}.1")
                self.open()
            self.f.write(line)
            self.size += len(line)
        except OSError as e:                              # full disk must not kill the sensor
            print(f"log write failed: {e.strerror}", file=sys.stderr)


class Trap:
    def __init__(self, log, deadline=DEADLINE, per_min=PER_IP_PER_MIN, every=TARPIT_EVERY, longest=TARPIT_MAX, acme=None):
        self.acme = acme
        self.log, self.deadline, self.per_min = log, deadline, per_min
        self.every, self.longest = every, longest
        self.active, self.held = Counter(), Counter()
        self.minute, self.seen, self.dropped = 0, Counter(), 0
        # --- engagement additions ---
        self.uploaded = set()           # bounded fake-persistence store, see respond()
        self.heat = Counter()           # per-ip cumulative suspicion, decayed each minute like self.seen
        self.heat_minute = 0

    def emit(self, event):
        minute = int(time.time() // 60)
        if minute != self.minute:
            if self.dropped:
                self.log.write({"time": now(), "type": "rate-limited", "dropped": self.dropped})
            self.minute, self.dropped = minute, 0
            self.seen.clear()
        ip = event["src_ip"]
        self.seen[ip] += 1
        if self.seen[ip] > self.per_min:
            self.dropped += 1
        else:
            self.log.write(event)

    def bump_heat(self, ip, tags):
        minute = int(time.time() // 60)
        if minute != self.heat_minute:
            self.heat_minute = minute
            self.heat.clear()          # decay: heat resets every minute rather than growing forever
        if TARPIT_TAGS & set(tags):
            self.heat[ip] += HEAT_PER_TAG

    def tarpit_pace(self, ip):
        """Scale drip interval/duration by this source's recent suspicion, capped hard."""
        h = self.heat.get(ip, 0)
        every = min(self.every + h, HEAT_EVERY_CAP)
        longest = min(self.longest + h * 20, HEAT_LONGEST_CAP)
        return every, longest

    def admit(self, ip, writer):
        if sum(self.active.values()) >= MAX_CONNS or self.active[ip] >= MAX_PER_IP:
            writer.transport.abort()
            return False
        self.active[ip] += 1
        return True

    def may_hold(self, ip):
        return sum(self.held.values()) < TARPIT_SLOTS and self.held[ip] < TARPIT_PER_IP

    async def drip(self, reader, writer, ip, make, info, every=None, longest=None):
        """Feed a client slowly until it leaves or the time cap, then log how long it stayed."""
        every = self.every if every is None else every
        longest = self.longest if longest is None else longest
        self.held[ip] += 1
        start, sent = time.monotonic(), 0
        try:
            while time.monotonic() - start < longest:
                data = make()
                writer.write(data)
                async with asyncio.timeout(every * 2):
                    await writer.drain()
                sent += len(data)
                try:
                    async with asyncio.timeout(every):
                        if not await reader.read(1024):
                            break                      # client hung up
                    await asyncio.sleep(every)    # ignore chatter, keep the pace
                except TimeoutError:
                    pass
        except (OSError, ssl.SSLError, TimeoutError):
            pass
        finally:
            self.held[ip] -= 1
            if not self.held[ip]:
                del self.held[ip]
            self.emit({"time": now(), "type": "tarpit", "src_ip": ip, "bytes_sent": sent,
                       "held_seconds": round(time.monotonic() - start, 1), **info})

    def release(self, ip):
        self.active[ip] -= 1
        if not self.active[ip]:
            del self.active[ip]

    async def handle_ssh(self, reader, writer):
        """SSH banner tarpit: clients must accept any number of lines before the version string."""
        ip = str((writer.get_extra_info("peername") or ("?",))[0])
        if not self.admit(ip, writer):
            return
        try:
            if self.may_hold(ip):
                port = (writer.get_extra_info("sockname") or ("?", 0))[1]
                every, longest = self.tarpit_pace(ip)
                await self.drip(reader, writer, ip, lambda: secrets.token_hex(8).encode() + b"\r\n",
                                {"service": "ssh", "dst_port": port}, every=every, longest=longest)
        finally:
            self.release(ip)
            writer.transport.abort()

    async def read_request(self, reader, got):
        """Fill `got` as bytes arrive, so a timeout still leaves what was received."""
        while b"\r\n\r\n" not in got["head"] and b"\n\n" not in got["head"]:
            if len(got["head"]) >= MAX_HEAD:
                got["truncated"] = True
                return
            chunk = await reader.read(min(4096, MAX_HEAD - len(got["head"])))
            if not chunk:
                return
            got["head"] += chunk
            if len(got["head"]) >= 4 and not re.match(rb"[A-Z]{3,10}[ \r\n]|[A-Z]{1,10}$", got["head"][:11]):
                return                                    # not HTTP: keep what came and stop
        m = re.search(rb"\r\n\r\n|\n\n", got["head"])
        got["head"], got["body"] = got["head"][:m.start()], got["head"][m.end():]
        head = got["head"].lower()
        length = re.search(rb"\ncontent-length:[ \t]*(\d{1,12})[ \t\r]*(?:\n|$)", head)
        chunked = re.search(rb"\ntransfer-encoding:[^\n]*chunked", head)
        if b"100-continue" in head:
            got["continue"]()
        want = int(length.group(1)) if length else None
        while len(got["body"]) < MAX_BODY:
            if chunked:                                   # kept raw, chunk framing included
                if got["body"].endswith(b"0\r\n\r\n"):
                    break
            elif want is None or len(got["body"]) >= want:
                break
            chunk = await reader.read(min(8192, MAX_BODY - len(got["body"])))
            if not chunk:
                break
            got["body"] += chunk
        got["truncated"] = len(got["body"]) >= MAX_BODY and (chunked or (want or 0) > MAX_BODY)
        got["body"] = got["body"][:MAX_BODY]

    async def handle(self, reader, writer):
        peer = writer.get_extra_info("peername") or ("?", 0)
        ip = str(peer[0])
        if not self.admit(ip, writer):
            return
        got = {"head": b"", "body": b"", "truncated": False,
               "continue": lambda: writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")}
        timed_out = False
        try:
            try:
                async with asyncio.timeout(self.deadline):
                    await self.read_request(reader, got)
            except TimeoutError:
                timed_out = True
            except (OSError, ssl.SSLError):
                pass
            sock = writer.get_extra_info("sockname") or ("?", 0)
            tls = writer.get_extra_info("ssl_object")
            event = {"time": now(), "id": uuid.uuid4().hex, "type": "http", "src_ip": ip, "src_port": peer[1],
                     "dst_port": sock[1], "tls": tls is not None, "sni": getattr(tls, "trap_sni", None),
                     "timed_out": timed_out, "truncated": got["truncated"]}
            lines = got["head"].decode("latin-1").split("\n")
            first = re.fullmatch(r"([A-Z]{3,10}) ([^ \r]+)(?: (HTTP/\d\.\d))?\r?", lines[0])
            reply, hold = None, None
            if first:
                method, target, version = first.groups()
                headers = [(k.strip()[:128], v.strip()[:2048]) for k, sep, v in
                           (h.partition(":") for h in lines[1:101]) if sep]
                body = got["body"]
                status, reply = respond(method, target, ip=ip, uploaded=self.uploaded)
                lower = {k.lower(): v for k, v in headers}
                tags = classify(method, target, headers, body)
                self.bump_heat(ip, tags)
                event.update(method=method, path=target.split("?", 1)[0][:2048],
                             query=target.partition("?")[2][:4096], version=version,
                             host=lower.get("host"), user_agent=lower.get("user-agent"),
                             headers=headers, status=status, tags=tags,
                             body_len=len(body), body_sha256=hashlib.sha256(body).hexdigest() if body else None,
                             body_text=body[:4096].decode("utf-8", "replace"),
                             body_b64=base64.b64encode(body).decode())
                challenge = acme_reply(self.acme, method, target)
                if challenge:
                    reply, event["status"] = challenge, 200
                    event["tags"].append("acme-check")
                if not challenge and not timed_out and method != "HEAD" and version == "HTTP/1.1" \
                        and wants_tarpit(method, target, event["tags"]) and self.may_hold(ip):
                    hold = {"service": "http", "dst_port": event["dst_port"], "path": event["path"][:512],
                            "request_id": event["id"]}
                    event["status"], reply = 200, None
                    event["tarpitted"] = True
            else:
                raw = (got["head"] + got["body"])[:4096]
                if not raw:
                    event["type"] = "connect"
                else:
                    event.update(type="non-http", raw_b64=base64.b64encode(raw).decode())
            self.emit(event)
            if hold:
                writer.write(TARPIT_HEAD)
                every, longest = self.tarpit_pace(ip)
                await self.drip(reader, writer, ip, lambda: chunk(drip_line()), hold, every=every, longest=longest)
            if reply:
                writer.write(reply)
                async with asyncio.timeout(5):
                    await writer.drain()
        except (OSError, ssl.SSLError, TimeoutError):
            pass
        except Exception as e:                            # a parser bug must be visible, never fatal
            print(f"handler error: {type(e).__name__}", file=sys.stderr)
        finally:
            self.release(ip)
            writer.close()
            try:
                async with asyncio.timeout(3):
                    await writer.wait_closed()
            except (OSError, ssl.SSLError, TimeoutError):
                writer.transport.abort()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def tls_context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)

    def sni(obj, name, _):
        obj.trap_sni = (name or "")[:255] or None
    ctx.sni_callback = sni
    return ctx


def setup_bait(path):
    try:
        apply_bait(load_bait(path))
    except FileNotFoundError:
        # A native install without the file still gets unique values, but only for this run:
        # after a restart, reuse of the old values is no longer recognised.
        print(f"warning: {path} not found; using random bait for this run only. "
              f"Create it once with: webtrap.py --write-bait {path}", file=sys.stderr)
        apply_bait(new_bait())
    except (OSError, ValueError) as e:
        sys.exit(f"cannot use bait file: {e}")


async def serve(args):
    setup_bait(args.bait)
    trap = Trap(Log(args.log), per_min=args.per_min, every=args.every, acme=args.acme_dir)
    servers = [await asyncio.start_server(trap.handle, args.bind, p, backlog=128) for p in args.http]
    if args.https:
        ctx = tls_context(args.cert, args.key)
        servers += [await asyncio.start_server(trap.handle, args.bind, p, ssl=ctx, backlog=128,
                                               ssl_handshake_timeout=8, ssl_shutdown_timeout=3) for p in args.https]
    servers += [await asyncio.start_server(trap.handle_ssh, args.bind, p, backlog=128) for p in args.ssh_tarpit]
    stop = asyncio.Event()
    for s in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(s, stop.set)
    print(f"listening http={args.http} https={args.https}", file=sys.stderr)
    await stop.wait()
    for s in servers:
        s.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--http", type=int, nargs="*", default=[80])
    ap.add_argument("--https", type=int, nargs="*", default=[443])
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--log", default="/var/log/webtrap/events.jsonl")
    ap.add_argument("--ssh-tarpit", type=int, nargs="*", default=[])
    ap.add_argument("--every", type=float, default=TARPIT_EVERY, help="seconds between tarpit drips")
    ap.add_argument("--acme-dir", help="folder holding certificate challenge files")
    ap.add_argument("--per-min", type=int, default=PER_IP_PER_MIN, help="logged events per source per minute")
    ap.add_argument("--bait", default=BAIT_FILE, help="this install's bait passwords (JSON)")
    ap.add_argument("--write-bait", metavar="FILE", help="create FILE with new random bait passwords if it doesn't exist, then exit")
    args = ap.parse_args()
    if args.write_bait:
        created = write_bait(args.write_bait)
        load_bait(args.write_bait)       # fail loudly on a hand-edited, invalid file
        print(f"{args.write_bait}: {'created' if created else 'already exists, kept'}", file=sys.stderr)
        return
    asyncio.run(serve(args))


if __name__ == "__main__":
    main()
