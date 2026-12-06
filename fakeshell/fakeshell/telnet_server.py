"""
A minimal stdlib-socket Telnet server that accepts any credentials and
drops the session into the SAME FakeShellSession the SSH-side fakeshell
honeypot uses (fakeshell/shell.py) - same fake filesystem, same per-session
logging, same honeytoken/tripwire behavior. Just a second, cleartext front
door reusing all the same interpretation logic.

No paramiko/crypto needed: Telnet only needs IAC option negotiation (RFC
854), not a handshake, and scripted IoT-botnet-style clients (the Telnet
side's usual traffic) rarely negotiate anything elaborate anyway - this
offers WILL ECHO / WILL SUPPRESS_GO_AHEAD / WONT LINEMODE once, then
politely declines (DONT/WONT) whatever else a client proposes, and drops
subnegotiation blocks unread. Nothing here is a real terminal: it is a
small byte-level framing layer in front of the exact same string-matched,
side-effect-free FakeShellSession.run() dispatch as the SSH side.

Run this on a DIFFERENT port than fakeshell's SSH side (2223) - default
2323, the conventional alt-Telnet port - under the same restricted,
no-egress systemd-hardened user as the rest of the honeypot (see
fakeshell-telnet.service, installed by fakeshell/install.sh alongside the
SSH unit). Safety: identical to ssh_server.py - nothing here makes
outbound connections or executes attacker input.

Credential-stuffing / connection-flood resistance: same admission-control
shape as ssh_server.py (global + per-IP concurrency caps, per-IP rate
limit, one summarized log line per IP per reason per minute) - duplicated
here rather than imported, since this runs as its own separate systemd
unit/process with its own limits, not sharing in-process state with the
SSH listener.
"""

import socket
import threading
import time
import json
import os
from datetime import datetime, timezone
from collections import Counter

from . import filesystem as fs
from . import shell as fakeshell

BIND_PORT = 23  # moved from 2323: sits on the heavily-scanned port on purpose now
CONN_LOG_PATH = "/var/log/honeypot/fakeshell-connections.jsonl"

MAX_CONNS = 10        # global concurrent sessions (keep under this unit's TasksMax)
MAX_PER_IP = 3        # concurrent sessions from one source IP
PER_IP_PER_MIN = 15   # new connection attempts allowed per source per minute

_lock = threading.Lock()
_active = 0
_active_by_ip = Counter()
_attempts = Counter()
_attempts_minute = 0
_logged_blocked_this_minute = set()

# Telnet protocol constants (RFC 854) - just enough to negotiate cleanly
# and discard anything else without ever acting on it.
IAC = 255
DONT = 254
DO = 253
WONT = 252
WILL = 251
SB = 250
SE = 240
ECHO = 1
SUPPRESS_GA = 3
LINEMODE = 34


def _admit(ip):
    """Cheap, lock-protected check - same shape as ssh_server.py's. Returns
    (True, None) if this connection may proceed, or (False, reason) if it
    was dropped before spawning a thread for it."""
    global _attempts_minute
    minute = int(time.time() // 60)
    with _lock:
        if minute != _attempts_minute:
            _attempts_minute = minute
            _attempts.clear()
            _logged_blocked_this_minute.clear()
        _attempts[ip] += 1
        if _attempts[ip] > PER_IP_PER_MIN:
            reason = "per-ip-rate-limit"
        elif _active >= MAX_CONNS:
            reason = "global-concurrency-limit"
        elif _active_by_ip[ip] >= MAX_PER_IP:
            reason = "per-ip-concurrency-limit"
        else:
            return True, None
        if (ip, reason) not in _logged_blocked_this_minute:
            _logged_blocked_this_minute.add((ip, reason))
            print(f"telnet-connection-flood-blocked source={ip} reason={reason}", flush=True)
        return False, reason


def _enter(ip):
    global _active
    with _lock:
        _active += 1
        _active_by_ip[ip] += 1


def _leave(ip):
    global _active
    with _lock:
        _active -= 1
        _active_by_ip[ip] -= 1
        if _active_by_ip[ip] <= 0:
            del _active_by_ip[ip]


def _negotiate(sock):
    """Offer the minimal option set once; never block waiting for a reply -
    whatever the client sends back is just more bytes for _strip_iac to
    consume on the next read."""
    try:
        sock.sendall(bytes([IAC, WILL, ECHO, IAC, WILL, SUPPRESS_GA, IAC, WONT, LINEMODE]))
    except OSError:
        pass


def _strip_iac(data, sock):
    """Remove Telnet IAC sequences from a raw recv() chunk, politely
    declining (DONT/WONT) anything the client proposes and skipping
    subnegotiation blocks whole. Returns the remaining plain bytes -
    never anything that gets interpreted as a command, only displayed or
    matched as shell input downstream."""
    out = bytearray()
    i, n = 0, len(data)
    while i < n:
        b = data[i]
        if b == IAC and i + 1 < n:
            cmd = data[i + 1]
            if cmd in (DO, WILL) and i + 2 < n:
                opt = data[i + 2]
                reply = bytes([IAC, WONT if cmd == DO else DONT, opt])
                try:
                    sock.sendall(reply)
                except OSError:
                    pass
                i += 3
                continue
            if cmd in (DONT, WONT) and i + 2 < n:
                i += 3
                continue
            if cmd == SB:
                j = i + 2
                while j + 1 < n and not (data[j] == IAC and data[j + 1] == SE):
                    j += 1
                i = j + 2
                continue
            i += 2
            continue
        out.append(b)
        i += 1
    return bytes(out)


def _readline(sock, echo=True):
    """Read one line (CR or LF terminated), Telnet-stripped, with optional
    server-side echo (off for password entry - we already took ownership
    of echo via WILL ECHO above, so the client isn't echoing locally
    either). Returns None on EOF/disconnect."""
    buf = bytearray()
    while True:
        try:
            data = sock.recv(1024)
        except OSError:
            return None
        if not data:
            return None
        clean = _strip_iac(data, sock)
        for byte in clean:
            if byte in (13, 10):
                if echo:
                    try:
                        sock.sendall(b"\r\n")
                    except OSError:
                        pass
                return bytes(buf).decode(errors="replace").strip()
            if byte in (8, 127):  # backspace / DEL
                if buf:
                    buf.pop()
                    if echo:
                        try:
                            sock.sendall(b"\x08 \x08")
                        except OSError:
                            pass
                continue
            if byte < 32:
                continue  # drop other control bytes rather than echo them
            buf.append(byte)
            if echo:
                try:
                    sock.sendall(bytes([byte]))
                except OSError:
                    pass


def _log_incomplete(source_ip, dst_port, outcome, detail=None):
    """Record a connection that never reached a full session (dropped
    during login/password prompt, or a negotiation/protocol failure).
    Completed sessions are already logged by shell.py close()."""
    record = {
        "time": datetime.now(timezone.utc).isoformat(),
        "source_ip": source_ip,
        "dst_port": dst_port,
        "service": "fakeshell-telnet",
        "outcome": outcome,
    }
    if detail is not None:
        record["detail"] = str(detail)[:500]
    try:
        os.makedirs(os.path.dirname(CONN_LOG_PATH), exist_ok=True)
        with open(CONN_LOG_PATH, "a") as f:
            f.write(json.dumps(record) + "\n")
    except Exception:
        pass


def handle_connection(client_sock, addr):
    source_ip = addr[0]

    admitted, _reason = _admit(source_ip)
    if not admitted:
        try:
            client_sock.close()
        except Exception:
            pass
        return

    _enter(source_ip)
    session = None
    try:
        client_sock.settimeout(300)
        _negotiate(client_sock)

        client_sock.sendall(b"\r\n")
        client_sock.sendall(fs.HOSTNAME.encode() + b" login: ")
        username = _readline(client_sock, echo=True)
        if username is None:
            _log_incomplete(source_ip, BIND_PORT, "no_username")
            return
        client_sock.sendall(b"Password: ")
        _password = _readline(client_sock, echo=False)  # accepted, never checked or logged
        if _password is None:
            _log_incomplete(source_ip, BIND_PORT, "no_password", detail="username=" + repr(username))
            return

        session = fakeshell.FakeShellSession(source_ip, username or "root")
        prompt = "# " if session.is_root else "$ "
        client_sock.sendall(("\r\n" + fs.motd() + "\r\n\r\n" + prompt).encode())

        while True:
            line = _readline(client_sock, echo=True)
            if line is None:
                break
            if not line:
                client_sock.sendall(("\r\n" + prompt).encode())
                continue
            output = session.run(line)
            if output == "__EXIT__":
                client_sock.sendall(b"logout\r\n")
                break
            client_sock.sendall((output + "\r\n" + prompt).encode())
    except Exception as e:
        print(f"[fakeshell-telnet] session error from {source_ip}: {e}")
        _log_incomplete(source_ip, BIND_PORT, "handshake_error", detail=str(e))
    finally:
        if session is not None:
            session.close()
        try:
            client_sock.close()
        except Exception:
            pass
        _leave(source_ip)


def serve_forever(bind_host="0.0.0.0", bind_port=BIND_PORT):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_host, bind_port))
    sock.listen(50)
    print(f"[fakeshell-telnet] listening on {bind_host}:{bind_port}")
    while True:
        client, addr = sock.accept()
        threading.Thread(target=handle_connection, args=(client, addr), daemon=True).start()


if __name__ == "__main__":
    serve_forever()
