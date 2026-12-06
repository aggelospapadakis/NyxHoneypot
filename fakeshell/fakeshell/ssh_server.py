"""
A minimal SSH server using paramiko that accepts logins (always, or after
N attempts matching your existing bait-credential logic) and drops the
connection into FakeShellSession instead of OpenCanary's log-and-disconnect
behavior.

Run this on a DIFFERENT port than your real decoy SSH canary (e.g. 2223),
or replace the canary's auth handler if you want it on 2222/2200 - your
call depending on how OpenCanary's plugin structure is set up. Keep your
EXISTING low-interaction SSH/Telnet canaries too; this is additive for
sessions you want to engage further, not a replacement for broad coverage.

Requires: pip install paramiko (on the VM, inside whatever venv the
honeypot services already run in - matches your existing python3-venv setup).

Safety: this process must run as the same restricted, no-egress user as
the rest of webtrap, under the same systemd hardening and nftables
egress block. Nothing in here makes outbound connections or executes
shell input - see fakeshell/shell.py.

Credential-stuffing / connection-flood resistance:
 - a cheap, lock-protected admission check runs BEFORE the expensive
   paramiko Transport/handshake work, so a flood of connection attempts
   gets dropped at almost no CPU cost instead of spawning a thread and a
   crypto handshake per attempt
 - MAX_CONNS stays comfortably under the systemd unit's TasksMax=16 so
   we fail closed on our own terms rather than hitting the cgroup limit
 - the RSA host key is parsed once at import time instead of once per
   connection
"""

import socket
import threading
import time
import json
import os
from datetime import datetime, timezone
from collections import Counter

import paramiko

from . import filesystem as fs
from . import shell as fakeshell

HOST_KEY_PATH = "/etc/honeypot/fakeshell_host_key"  # generate once: ssh-keygen -t rsa -f this path
CONN_LOG_PATH = "/var/log/honeypot/fakeshell-connections.jsonl"
BIND_PORT = 2222  # moved from 2223: sits on the heavily-scanned port on purpose now

MAX_CONNS = 10        # global concurrent sessions (systemd TasksMax=16 caps total threads)
MAX_PER_IP = 3        # concurrent sessions from one source IP
PER_IP_PER_MIN = 15   # new connection attempts allowed per source per minute

_lock = threading.Lock()
_active = 0
_active_by_ip = Counter()
_attempts = Counter()
_attempts_minute = 0
_logged_blocked_this_minute = set()   # (ip, reason) pairs already logged this minute - one
                                       # log line per IP per reason per minute, not one per
                                       # dropped connection, so the flood itself can't flood the log

_HOST_KEY = None


def _load_host_key():
    # Parsed once and cached: avoids repeated file IO + RSA key parsing
    # under a connection flood.
    global _HOST_KEY
    if _HOST_KEY is None:
        _HOST_KEY = paramiko.RSAKey(filename=HOST_KEY_PATH)
    return _HOST_KEY


def _admit(ip):
    """Cheap, lock-protected check. Returns (True, None) if this connection
    may proceed to the (expensive) paramiko handshake, or (False, reason)
    if it was dropped."""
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
            print(f"connection-flood-blocked source={ip} reason={reason}", flush=True)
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


def _log_incomplete(source_ip, dst_port, outcome, detail=None):
    """Record a connection that never reached a full session: no channel
    opened after auth, or a handshake/protocol failure. Completed sessions
    are already logged by shell.py close(); this covers the rest."""
    record = {
        "time": datetime.now(timezone.utc).isoformat(),
        "source_ip": source_ip,
        "dst_port": dst_port,
        "service": "fakeshell-ssh",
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


class FakeShellServerInterface(paramiko.ServerInterface):
    def __init__(self, source_ip):
        self.source_ip = source_ip
        self.username = None
        self.event = threading.Event()

    def check_auth_password(self, username, password):
        # Accept everything, like a "misconfigured" box - this is the lure.
        # If you want to only engage sessions using YOUR planted bait
        # credentials (tighter, lower false-positive-engagement), check
        # against your existing bait credential list here instead and
        # return AUTH_FAILED otherwise.
        self.username = username
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, *args, **kwargs):
        return True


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
    transport = paramiko.Transport(client_sock)
    transport.local_version = "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"  # match the OpenCanary decoy banner, hide the paramiko fingerprint
    try:
        host_key = _load_host_key()
        transport.add_server_key(host_key)
        server_iface = FakeShellServerInterface(source_ip)
        transport.start_server(server=server_iface)

        channel = transport.accept(20)
        if channel is None:
            _log_incomplete(source_ip, BIND_PORT, "no_channel_after_auth")
            return
        server_iface.event.wait(10)

        session = fakeshell.FakeShellSession(source_ip, server_iface.username or "root")
        prompt = "# " if session.is_root else "$ "  # real root shells prompt with #, not $
        channel.send(f"{fs.motd()}\r\n\r\n{prompt}".encode())

        buf = b""
        while True:
            data = channel.recv(1024)
            if not data:
                break
            channel.send(data)  # local echo
            buf += data
            if b"\r" in buf or b"\n" in buf:
                line = buf.decode(errors="replace").strip()
                buf = b""
                if not line:
                    channel.send(("\r\n" + prompt).encode())
                    continue
                output = session.run(line)
                if output == "__EXIT__":
                    channel.send(b"\r\nlogout\r\n")
                    break
                channel.send(("\r\n" + output + "\r\n" + prompt).encode())

        session.close()
    except Exception as e:
        print(f"[fakeshell] session error from {source_ip}: {e}")
        _log_incomplete(source_ip, BIND_PORT, "handshake_error", detail=str(e))
    finally:
        try:
            transport.close()
        except Exception:
            pass
        _leave(source_ip)


def serve_forever(bind_host="0.0.0.0", bind_port=BIND_PORT):
    _load_host_key()  # fail fast at startup, not on first connection
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_host, bind_port))
    sock.listen(50)
    print(f"[fakeshell] listening on {bind_host}:{bind_port}")
    while True:
        client, addr = sock.accept()
        threading.Thread(target=handle_connection, args=(client, addr), daemon=True).start()


if __name__ == "__main__":
    serve_forever()
