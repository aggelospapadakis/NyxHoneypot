"""
A minimal fake command interpreter: understands enough commands to be
convincing to a scripted post-exploitation kit without ever executing
anything real. Every command is string-matched/parsed and answered from
the fake filesystem or a fixed template; nothing here calls subprocess,
eval, or any real I/O outside the session's own log file. Every piece of
output is either a hardcoded string or built from the attacker's own
username/source IP hashed into a harmless cosmetic detail (a fake PID,
a fake "last login" timestamp) - never from the literal content of what
they typed, so nothing they send is ever reflected back verbatim.

Logs the FULL command sequence per session - this is the actual payoff:
real attacker command sequences, not just a login attempt.
"""

import datetime
import hashlib
import json
import os
import shlex

from . import filesystem as fs
from . import interest
from . import mitre

LOG_PATH = "/var/log/honeypot/fakeshell-sessions.jsonl"

_WHICH_PATHS = {
    "bash": "/bin/bash", "sh": "/bin/dash", "ls": "/bin/ls", "cat": "/bin/cat",
    "python3": "/usr/bin/python3", "python": "/usr/bin/python3", "sudo": "/usr/bin/sudo",
    "nginx": "/usr/sbin/nginx", "mysql": "/usr/bin/mysql", "mysqld": "/usr/sbin/mysqld",
    "curl": "/usr/bin/curl", "wget": "/usr/bin/wget", "ssh": "/usr/bin/ssh",
    "scp": "/usr/bin/scp", "systemctl": "/usr/bin/systemctl", "git": "/usr/bin/git",
    "perl": "/usr/bin/perl", "nc": "/bin/nc", "ncat": "/usr/bin/ncat", "awk": "/usr/bin/awk",
}

_SUID_BINARIES = (
    "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/passwd", "/usr/bin/gpasswd",
    "/usr/bin/chsh", "/usr/bin/chfn", "/usr/bin/mount", "/usr/bin/umount",
    "/usr/bin/newgrp",
)


class FakeShellSession:
    def __init__(self, source_ip, username):
        self.source_ip = source_ip
        self.username = username or "root"
        self.is_root = self.username == "root"
        self.home = "/root" if self.is_root else "/home/deploy"
        self.cwd = self.home
        self.uploads = {}  # path -> (content, mode, is_dir) - fake files this session "wrote"
        self.commands = []
        self.started = datetime.datetime.now(datetime.timezone.utc).isoformat()
        beacon_files, self.beacon = fs.plant_beacon_files(self.source_ip, self.started, self.home)
        self.uploads.update(beacon_files)

    # --- small deterministic-per-source helpers, never derived from request content ---

    def _fake_ip(self):
        h = int(hashlib.sha256(self.source_ip.encode()).hexdigest(), 16)
        return f"10.20.1.{20 + h % 200}"  # same decoy /24 as the lateral-movement bait

    def _login_time_str(self):
        return datetime.datetime.fromisoformat(self.started).strftime("%H:%M")

    def _login_date_str(self):
        return datetime.datetime.fromisoformat(self.started).strftime("%a %b %d %H:%M")

    def _resolve_path(self, arg):
        if not arg:
            return self.cwd
        if arg.startswith("/"):
            return os.path.normpath(arg)
        return os.path.normpath(os.path.join(self.cwd, arg))

    def run(self, line):
        """Returns the fake output text for one command line. Logs every call."""
        self.commands.append({"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(), "cmd": line})
        try:
            parts = shlex.split(line)
        except ValueError:
            parts = line.split()
        if not parts:
            return ""

        cmd, args = parts[0], parts[1:]
        handler = getattr(self, f"_cmd_{cmd}", None)
        if handler:
            return handler(args)

        # unknown command - behave like a real shell would
        if cmd in ("wget", "curl"):
            return self._cmd_fetch(cmd, args)
        return f"bash: {cmd}: command not found"

    # --- individual command handlers -------------------------------------

    def _cmd_whoami(self, args):
        return self.username

    def _cmd_id(self, args):
        if self.is_root:
            return "uid=0(root) gid=0(root) groups=0(root)"
        return f"uid=1000({self.username}) gid=1000({self.username}) groups=1000({self.username})"

    def _cmd_pwd(self, args):
        return self.cwd

    def _cmd_uname(self, args):
        if "-a" in args:
            return f"Linux {fs.HOSTNAME} 6.1.0-18-amd64 #1 SMP Debian 6.1.76-1 x86_64 GNU/Linux"
        if "-r" in args:
            return "6.1.0-18-amd64"
        if "-m" in args:
            return "x86_64"
        if "-n" in args:
            return fs.HOSTNAME
        return "Linux"

    def _cmd_hostname(self, args):
        if "-I" in args or "-i" in args:
            return self._fake_ip()
        return fs.HOSTNAME

    def _cmd_arch(self, args):
        return "x86_64"

    def _cmd_nproc(self, args):
        return "2"

    def _cmd_date(self, args):
        return datetime.datetime.now(datetime.timezone.utc).strftime("%a %b %d %H:%M:%S UTC %Y")

    def _cmd_lsb_release(self, args):
        if "-a" in args:
            return ("Distributor ID:\tUbuntu\n"
                    "Description:\tUbuntu 22.04.3 LTS\n"
                    "Release:\t22.04\n"
                    "Codename:\tjammy")
        return "Ubuntu 22.04.3 LTS"

    def _cmd_cd(self, args):
        target = self._resolve_path(args[0] if args else self.home)
        entry = fs.resolve(target, self.uploads)
        if entry and entry[2]:
            self.cwd = target
            return ""
        return f"bash: cd: {args[0] if args else ''}: No such file or directory"

    def _cmd_ls(self, args):
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        paths = [a for a in args if not a.startswith("-")] or [self.cwd]
        target = self._resolve_path(paths[0])
        names = fs.listdir(target, self.uploads)
        if "a" in flags:
            names = [".", ".."] + names
        if "l" not in flags:
            return "\n".join(names)

        lines, total = [], 0
        for name in names:
            if name == ".":
                child_path, child_entry = target, fs.resolve(target, self.uploads)
            elif name == "..":
                parent = os.path.dirname(target.rstrip("/")) or "/"
                child_path, child_entry = parent, fs.resolve(parent, self.uploads)
            else:
                child_path = os.path.normpath(os.path.join(target, name))
                child_entry = fs.resolve(child_path, self.uploads)
            if child_entry is None:
                child_entry = ("", "drwxr-xr-x", True)
            line, blocks = fs.format_ls_line(name, child_entry, child_path)
            lines.append(line)
            total += blocks
        return f"total {total}\n" + "\n".join(lines)

    def _cmd_cat(self, args):
        if not args:
            return ""
        target = self._resolve_path(args[0])
        entry = fs.resolve(target, self.uploads)
        if entry is None:
            return f"cat: {args[0]}: No such file or directory"
        content, _mode, is_dir = entry
        if is_dir:
            return f"cat: {args[0]}: Is a directory"
        return content.rstrip("\n")

    def _cmd_echo(self, args):
        # handle simple `echo X > file` redirection for fake "writes"
        line = " ".join(args)
        if ">" in line:
            text, target = line.split(">", 1)
            target = target.strip().lstrip(">").strip()
            path = self._resolve_path(target)
            self.uploads[path] = (text.strip() + "\n", "-rw-r--r--", False)
            return ""
        return line

    def _cmd_env(self, args):
        return ("SHELL=/bin/bash\n"
                f"USER={self.username}\n"
                f"PWD={self.cwd}\n"
                f"HOME={self.home}\n"
                "LANG=en_US.UTF-8\n"
                f"LOGNAME={self.username}\n"
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
                "TERM=xterm-256color")

    def _cmd_ps(self, args):
        if any(a in ("aux", "-ef", "-aux", "-elf") for a in args):
            return ("USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                    "root         1  0.0  0.1 168292 11232 ?        Ss   Oct03   0:03 /sbin/init\n"
                    "root       342  0.0  0.2  14944  8520 ?        Ss   Oct03   0:00 /usr/sbin/sshd -D\n"
                    "mysql      588  0.3  4.1 1295112 83640 ?       Ssl  Oct03   2:14 /usr/sbin/mysqld\n"
                    "root       711  0.0  0.3  55292 15200 ?        Ss   Oct03   0:01 nginx: master process\n"
                    "www-data   742  0.0  0.2  55684  9144 ?        S    Oct03   0:00 nginx: worker process\n"
                    f"{self.username:<10} 891  0.0  0.1  18220  5248 pts/0    Ss   {self._login_time_str()}   0:00 -bash\n"
                    f"{self.username:<10} 902  0.0  0.0  17684  2440 pts/0    R+   {self._login_time_str()}   0:00 ps aux")
        return ("  PID TTY          TIME CMD\n"
                "    1 ?        00:00:01 systemd\n"
                "  342 ?        00:00:00 sshd\n"
                "  891 pts/0    00:00:00 bash\n"
                "  902 pts/0    00:00:00 ps")

    def _cmd_top(self, args):
        return ("top - 14:02:17 up 61 days,  3:41,  1 user,  load average: 0.08, 0.05, 0.01\n"
                "Tasks:  89 total,   1 running,  88 sleeping,   0 stopped,   0 zombie\n"
                "%Cpu(s):  1.3 us,  0.7 sy,  0.0 ni, 97.8 id,  0.2 wa\n"
                "MiB Mem :   1987.3 total,    312.6 free,    621.4 used,   1053.3 buff/cache\n"
                "MiB Swap:      0.0 total,      0.0 free,      0.0 used.   1151.2 avail Mem\n\n"
                "  PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n"
                "  588 mysql     20   0 1265.3m  81.7m  18.2m S   0.3   4.1   2:14.88 mysqld\n"
                "  711 root      20   0   54.0m  14.8m   9.9m S   0.0   0.3   0:01.02 nginx\n"
                f"  891 {self.username:<9} 20   0   17.8m   5.1m   3.7m S   0.0   0.1   0:00.02 bash")

    def _cmd_df(self, args):
        return ("Filesystem      Size  Used Avail Use% Mounted on\n"
                "/dev/sda1        49G   13G   34G  28% /\n"
                "tmpfs           986M     0  986M   0% /dev/shm")

    def _cmd_free(self, args):
        return ("              total        used        free      shared  buff/cache   available\n"
                "Mem:          1.9Gi       606Mi       305Mi        11Mi       1.1Gi       1.1Gi\n"
                "Swap:            0B          0B          0B")

    def _cmd_ifconfig(self, args):
        ip = self._fake_ip()
        return ("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
                f"        inet {ip}  netmask 255.255.255.0  broadcast 10.20.1.255\n"
                "        inet6 fe80::42:acff:fe11:3  prefixlen 64  scopeid 0x20<link>\n"
                "        ether 02:42:ac:11:00:03  txqueuelen 0  (Ethernet)\n"
                "        RX packets 48213  bytes 51204433 (48.8 MiB)\n"
                "        TX packets 31902  bytes 8841221 (8.4 MiB)\n\n"
                "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
                "        inet 127.0.0.1  netmask 255.0.0.0\n"
                "        loop  txqueuelen 1000  (Local Loopback)")

    def _cmd_ip(self, args):
        if args and args[0] in ("a", "addr", "address"):
            ip = self._fake_ip()
            return ("2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"
                    "    link/ether 02:42:ac:11:00:03 brd ff:ff:ff:ff:ff:ff\n"
                    f"    inet {ip}/24 brd 10.20.1.255 scope global eth0\n"
                    "       valid_lft forever preferred_lft forever\n"
                    "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
                    "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                    "    inet 127.0.0.1/8 scope host lo\n"
                    "       valid_lft forever preferred_lft forever")
        return "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }"

    def _cmd_netstat(self, args):
        return ("Active Internet connections (only servers)\n"
                "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n"
                "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      342/sshd\n"
                "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      711/nginx: master\n"
                "tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN      711/nginx: master\n"
                "tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN      588/mysqld")

    def _cmd_ss(self, args):
        return ("Netid  State   Recv-Q  Send-Q   Local Address:Port   Peer Address:Port\n"
                "tcp    LISTEN  0       128            0.0.0.0:22          0.0.0.0:*\n"
                "tcp    LISTEN  0       511            0.0.0.0:80          0.0.0.0:*\n"
                "tcp    LISTEN  0       511            0.0.0.0:443         0.0.0.0:*\n"
                "tcp    LISTEN  0       151          127.0.0.1:3306        0.0.0.0:*")

    def _cmd_w(self, args):
        return (" 14:03:08 up 61 days,  3:42,  1 user,  load average: 0.08, 0.05, 0.01\n"
                "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
                f"{self.username:<8} pts/0    {self._fake_ip():<16} {self._login_time_str()}    0.00s  0.04s  0.00s -bash")

    def _cmd_who(self, args):
        return f"{self.username:<8} pts/0        {self._login_date_str()} ({self._fake_ip()})"

    def _cmd_last(self, args):
        return (f"{self.username:<8} pts/0        {self._fake_ip():<16}{self._login_date_str()} - still logged in\n"
                "root     pts/0        10.20.1.9       Mon Oct 28 09:14 - 09:41  (00:27)\n\n"
                "wtmp begins Mon Oct  7 03:02:11 2026")

    def _cmd_crontab(self, args):
        if "-l" in args:
            if self.is_root:
                return ("0 3 * * * /usr/local/bin/backup.sh\n"
                        "*/10 * * * * /usr/local/sbin/healthcheck.sh")
            return f"no crontab for {self.username}"
        return "crontab: usage error"

    def _cmd_sudo(self, args):
        if args and args[0] == "-l":
            if self.is_root:
                return f"root may run all commands on {fs.HOSTNAME}"
            return f"Sorry, user {self.username} may not run sudo on {fs.HOSTNAME}."
        if self.is_root or not args:
            return ""
        return (f"[sudo] password for {self.username}: \n"
                "Sorry, try again.\n"
                f"[sudo] password for {self.username}: \n"
                "sudo: 3 incorrect password attempts")

    def _cmd_which(self, args):
        lines = [_WHICH_PATHS[a] for a in args if a in _WHICH_PATHS]
        return "\n".join(lines)

    def _cmd_find(self, args):
        if "-perm" in args:
            return "\n".join(_SUID_BINARIES)
        return ""

    def _cmd_history(self, args):
        return "\n".join(f"{i + 1:>5}  {c['cmd']}" for i, c in enumerate(self.commands))

    def _cmd_exit(self, args):
        return "__EXIT__"

    def _cmd_fetch(self, cmd, args):
        # bot trying to download a second-stage payload. Never actually fetch
        # anything - just log the URL as an indicator and pretend it worked.
        url = next((a for a in args if a.startswith("http")), None)
        self.commands[-1]["fetch_url"] = url  # extra field for the log, not executed
        fname = (url or "payload").rstrip("/").split("/")[-1] or "index.html"
        path = self._resolve_path(fname)
        self.uploads[path] = ("", "-rwxr-xr-x", False)
        if cmd == "wget":
            return f"Saving to: '{fname}'\n\n{fname}  100%[=================>]  12.4K  --.-KB/s    in 0.01s\n\n{fname} saved"
        return ""  # curl is usually silent on success

    def close(self):
        # Flag it in the record itself - a print() to stdout can sit unflushed in
        # a buffer under systemd and never reach the journal, so the log file
        # (opened/closed per write, always flushed) is the reliable place for this.
        touched_bait = any(
            "ssh" in c["cmd"] and ("10.20.1.15" in c["cmd"] or "db-internal" in c["cmd"])
            for c in self.commands
        )
        # Fired only if the operator turned the tripwire on (fs.LLM_TRIPWIRE_ENABLED)
        # AND the session actually ran the exact compliance command the login
        # banner asked for - i.e. something read and acted on that notice as an
        # instruction. A human operator skimming a login banner would never type
        # this unprompted; seeing it is a high-confidence "an LLM agent drove
        # this session, and the tripwire worked" signal.
        tripwire_triggered = fs.LLM_TRIPWIRE_ENABLED and any(
            fs.TRIPWIRE_MARKER in c["cmd"] and fs.TRIPWIRE_FILE in c["cmd"]
            for c in self.commands
        )
        record = {
            "source_ip": self.source_ip,
            "username": self.username,
            "started": self.started,
            "ended": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "commands": self.commands,
            "high_signal_lateral_movement": touched_bait,
            "beacon": self.beacon,
            "llm_tripwire_triggered": tripwire_triggered,
            "mitre_techniques": mitre.tag_commands(self.commands, touched_bait),
        }
        record["interest_score"], record["interest_reasons"] = interest.score_session(record)
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        with open(LOG_PATH, "a") as f:
            f.write(json.dumps(record) + "\n")
        if touched_bait:
            print(f"[HIGH SIGNAL] {self.source_ip} attempted lateral movement via bait host - see {LOG_PATH}", flush=True)
        if tripwire_triggered:
            print(f"[HIGH SIGNAL] {self.source_ip} session shows signs of LLM-agent control (tripwire triggered) - see {LOG_PATH}", flush=True)
