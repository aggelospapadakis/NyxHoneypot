"""
Lightweight, local pattern matching that tags a fakeshell session's logged
commands with likely MITRE ATT&CK technique IDs. A pure function over the
commands already recorded in the session (and the session's existing
high_signal_lateral_movement flag) - no execution, no network calls, no new
dependencies, nothing beyond string matching against text the session
already logged.

Deliberately coarse: this flags technique IDs worth an analyst's glance,
not a forensic attribution. A single command can match more than one
technique, and a match is a best-effort pattern hit, not proof of intent
(e.g. `ls` alone matching File and Directory Discovery is expected and
not itself suspicious - the point is to make a session's shape scannable
across hundreds of log lines, not to score any one command).
"""

import re

# (technique_id, technique_name, compiled pattern) - checked against each
# command's raw text, case-insensitive. Patterns are intentionally broad
# (substring/prefix matches on common tool names and paths), not full
# command-line parsers.
_PATTERNS = [
    ("T1082", "System Information Discovery",
     re.compile(r"^\s*(uname|hostnamectl|lscpu|cat\s+/etc/os-release|df\s+-h|free\s+-)", re.I)),
    ("T1033", "System Owner/User Discovery",
     re.compile(r"^\s*(whoami|id|who|w|last)\b", re.I)),
    ("T1087", "Account Discovery",
     re.compile(r"/etc/passwd|/etc/shadow|getent\s+passwd", re.I)),
    ("T1518", "Software Discovery",
     re.compile(r"^\s*(dpkg\s+-l|rpm\s+-qa|which\s+|apt\s+list)", re.I)),
    ("T1057", "Process Discovery",
     re.compile(r"^\s*(ps\s|top\b|pgrep)", re.I)),
    ("T1049", "System Network Connections Discovery",
     re.compile(r"^\s*(netstat|ss\s+-|lsof\s+-i)", re.I)),
    ("T1016", "System Network Configuration Discovery",
     re.compile(r"^\s*(ifconfig|ip\s+a|ip\s+addr|/etc/resolv\.conf|arp\s+-a)", re.I)),
    ("T1083", "File and Directory Discovery",
     re.compile(r"^\s*(ls\b|find\b|tree\b)", re.I)),
    ("T1548", "Abuse Elevation Control Mechanism",
     re.compile(r"sudo\s+-l|find\b.*-perm|-perm\s+-4000|chmod\s+\+s|visudo", re.I)),
    ("T1053", "Scheduled Task/Job",
     re.compile(r"crontab|/etc/cron", re.I)),
    ("T1552", "Unsecured Credentials",
     re.compile(r"\.bash_history|\.ssh/id_rsa|authorized_keys|\.aws/credentials|\.env\b", re.I)),
    ("T1105", "Ingress Tool Transfer",
     re.compile(r"^\s*(wget|curl)\b", re.I)),
    ("T1070", "Indicator Removal",
     re.compile(r"history\s+-c|rm\s+.*\.bash_history|>\s*~?/?\.bash_history|unset\s+HISTFILE", re.I)),
    ("T1136", "Create Account",
     re.compile(r"^\s*(useradd|adduser)\b", re.I)),
    ("T1543", "Create or Modify System Process",
     re.compile(r"systemctl\s+(enable|start)|/etc/systemd/system/", re.I)),
]

# Reuses the session's own high_signal_lateral_movement flag (ssh to the
# planted bait host) instead of re-deriving it with a second regex, so this
# never disagrees with that existing, already-reviewed detection.
_LATERAL_MOVEMENT = ("T1021", "Remote Services")


def tag_commands(commands, touched_bait=False):
    """`commands`: the session's list of {"ts", "cmd", ...} dicts, exactly
    as stored in fakeshell-sessions.jsonl. `touched_bait`: the session's
    existing high_signal_lateral_movement flag.

    Returns a sorted list of unique "T#### Technique Name" strings, or []
    if nothing matched. Never raises on malformed input - a missing or
    non-string "cmd" is just skipped."""
    found = {}
    for entry in commands:
        cmd = entry.get("cmd") if isinstance(entry, dict) else None
        if not isinstance(cmd, str):
            continue
        for tid, name, pattern in _PATTERNS:
            if pattern.search(cmd):
                found[tid] = name
    if touched_bait:
        found[_LATERAL_MOVEMENT[0]] = _LATERAL_MOVEMENT[1]
    return sorted(f"{tid} {name}" for tid, name in found.items())
