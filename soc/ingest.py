"""Log ingestion, cheap heuristic pre-scoring and de-duplication.

LLM time is the scarce resource, so the ingestion layer acts as Tier-0: every line is
parsed and scored by deterministic rules, and only events scoring at or above
``SOC_ESCALATION_THRESHOLD`` become incidents. A per-(ip, tag) cooldown stops a
brute-force burst from queueing hundreds of duplicate investigations.
"""
from __future__ import annotations

import json
import os
import re
import time
import uuid
from collections import defaultdict, deque
from pathlib import Path
from typing import Iterator

from .schemas import Artifact, SecurityEvent
from .store import Store

_FAILED = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
_ACCEPTED = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>\S+)")
_SUDO = re.compile(r"sudo:\s+(?P<user>\S+) : .*COMMAND=(?P<cmd>.*)$")
_BAD_CMD = [
    (re.compile(r"(?:curl|wget)\s+[^|]*\|\s*(?:ba)?sh", re.I), 45, "download_and_execute"),
    (re.compile(r"/dev/tcp/|\bnc(?:at)?\b.*\s-e\s", re.I), 50, "reverse_shell"),
    (re.compile(r"base64\s+(?:-d|--decode)", re.I), 30, "encoded_payload"),
    (re.compile(r"authorized_keys|useradd|adduser|crontab\s+-", re.I), 35, "persistence"),
    (re.compile(r"chmod\s+\+?[0-7x]*7[0-7x]*\s+/(?:tmp|dev/shm)", re.I), 30, "staged_binary"),
]


class Scorer:
    """Stateful heuristic scorer (sliding window of failed logins per source IP)."""

    def __init__(self, window_s: int = 300, cooldown_s: int = 600) -> None:
        self.window_s, self.cooldown_s = window_s, cooldown_s
        self._fails: dict[str, deque[float]] = defaultdict(deque)
        self._last_emit: dict[tuple[str, str], float] = {}

    def _fail_count(self, ip: str, now: float) -> int:
        q = self._fails[ip]
        while q and now - q[0] > self.window_s:
            q.popleft()
        return len(q)

    def score(self, line: str, now: float | None = None) -> SecurityEvent | None:
        """Return a scored event (never None for parsable lines; caller thresholds it)."""
        now = now or time.monotonic()
        parts = line.split()
        host = parts[3] if len(parts) > 4 and ":" in parts[2] else "unknown"
        ev = SecurityEvent(event_id=uuid.uuid4().hex[:12], source="auth.log", host=host, os="linux", raw=line.strip())
        score, tags = 0, []
        if m := _FAILED.search(line):
            ev.src_ip, ev.user = m["ip"], m["user"]
            self._fails[m["ip"]].append(now)
            n = self._fail_count(m["ip"], now)
            if n >= 5:
                score, tags = 30 + min(n, 30), ["auth_bruteforce_burst"]
            if m["user"] in {"root", "admin", "administrator"} or "invalid user" in line:
                score += 10
        elif m := _ACCEPTED.search(line):
            ev.src_ip, ev.user = m["ip"], m["user"]
            n = self._fail_count(m["ip"], now)
            if n >= 5:
                score, tags = 80, ["success_after_bruteforce"]
            elif m["user"] == "root":
                score, tags = 20, ["root_remote_login"]
        elif m := _SUDO.search(line):
            ev.user = m["user"]
            for rx, pts, tag in _BAD_CMD:
                if rx.search(m["cmd"]):
                    score, tags = score + pts, [*tags, tag]
        ev.heuristic_score, ev.heuristic_tags = min(score, 100), tags
        return ev

    def should_emit(self, ev: SecurityEvent, threshold: int, now: float | None = None) -> bool:
        """Threshold + cooldown gate."""
        if ev.heuristic_score < threshold:
            return False
        now = now or time.monotonic()
        key = (ev.src_ip or ev.user or ev.host, ",".join(ev.heuristic_tags))
        if now - self._last_emit.get(key, -1e9) < self.cooldown_s:
            return False
        self._last_emit[key] = now
        return True


class LogTailer:
    """Rotation-aware tail with persisted offsets (survives daemon restarts)."""

    def __init__(self, path: Path, store: Store) -> None:
        self.path, self.store = path, store

    def poll(self) -> Iterator[str]:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return
        saved = self.store.get_offset(str(self.path))
        offset = saved[1] if saved and saved[0] == st.st_ino and saved[1] <= st.st_size else 0
        if saved is None:
            offset = st.st_size  # first run: start at EOF, don't replay history
        with self.path.open("r", errors="replace") as fh:
            fh.seek(offset)
            for line in fh:
                if line.endswith("\n"):
                    offset += len(line.encode("utf-8", "replace"))
                    yield line
            self.store.set_offset(str(self.path), st.st_ino, offset)


def parse_jsonl_event(line: str) -> SecurityEvent | None:
    """Accept pre-normalised events (replay files, SIEM exports). Unknown keys are ignored."""
    try:
        d = json.loads(line)
        d.setdefault("event_id", uuid.uuid4().hex[:12])
        d["artifacts"] = [Artifact(**a) for a in d.get("artifacts", [])]
        allowed = SecurityEvent.model_fields.keys()
        return SecurityEvent(**{k: v for k, v in d.items() if k in allowed})
    except (ValueError, TypeError):
        return None


def replay_file(path: Path) -> Iterator[SecurityEvent]:
    """Yield events from a JSONL file (each line is a SecurityEvent-shaped object)."""
    for line in path.read_text().splitlines():
        if (ev := parse_jsonl_event(line)):
            yield ev
