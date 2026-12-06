"""
A lightweight "how interesting is this session" score for fakeshell logs,
layered on top of the flags shell.py's close() already records
(high_signal_lateral_movement, beacon, llm_tripwire_triggered) and the
MITRE tags from mitre.py. A pure function over one already-written session
record - no execution, no network calls, no new dependencies.

The score is a sorting aid for an analyst skimming many sessions, not a
verdict: a low score just means "looked like routine recon," a high score
means "worth reading this one first." Weights are hand-picked, not
statistically tuned - adjust freely for your own traffic.
"""

import datetime

# Base command names (first whitespace-separated token) treated as basic,
# expected recon that scripted scanners run on nearly every session -
# present on their own, they shouldn't push the score up.
_RECON_ONLY = {"whoami", "id", "uname", "pwd", "hostname", "exit"}


def _base_cmd(cmd):
    parts = cmd.strip().split()
    return parts[0] if parts else ""


def score_session(record):
    """`record`: a parsed fakeshell-sessions.jsonl line (dict), ideally
    already carrying mitre_techniques (mitre.tag_commands's output) -
    if absent, that factor simply contributes nothing.

    Returns (score: int 0-100, reasons: list[str]), reasons in the order
    they were scored. Never raises on a malformed/partial record - missing
    fields just don't contribute."""
    commands = record.get("commands") or []
    cmd_texts = [c.get("cmd", "") for c in commands if isinstance(c, dict) and c.get("cmd")]
    distinct = {c.strip() for c in cmd_texts if c.strip()}
    base_cmds = {_base_cmd(c) for c in distinct}
    beyond_recon = base_cmds - _RECON_ONLY

    score = 0
    reasons = []

    if beyond_recon:
        pts = min(len(beyond_recon) * 3, 30)
        score += pts
        reasons.append(f"{len(beyond_recon)} command(s) beyond basic recon (+{pts})")

    if len(distinct) >= 6:
        score += 5
        reasons.append(f"{len(distinct)} distinct commands run (+5)")

    if record.get("high_signal_lateral_movement"):
        score += 30
        reasons.append("attempted lateral movement via planted bait host (+30)")

    if record.get("beacon"):
        score += 10
        reasons.append("session received the planted honeytoken bait file (+10)")

    if record.get("llm_tripwire_triggered"):
        score += 25
        reasons.append("LLM-agent tripwire triggered (+25)")

    techniques = record.get("mitre_techniques") or []
    if techniques:
        pts = min(len(techniques) * 4, 20)
        score += pts
        reasons.append(f"{len(techniques)} MITRE technique(s) tagged (+{pts})")

    duration = 0.0
    try:
        start = datetime.datetime.fromisoformat(record["started"])
        end = datetime.datetime.fromisoformat(record["ended"])
        duration = (end - start).total_seconds()
    except Exception:
        pass
    if duration >= 60:
        score += 10
        reasons.append(f"session ran {duration:.0f}s (+10)")

    return min(score, 100), reasons
