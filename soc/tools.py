"""Deterministic analysis tools available to the specialists.

Design constraints (security-relevant):

* **Read-only / static.** Nothing here executes, imports, or detonates a sample.
* **Evidence jail.** Artifact paths are resolved (symlinks included) and must stay
  under ``SOC_EVIDENCE_DIR``; a log line cannot talk an agent into reading /etc/shadow.
* **Bounded.** Size, string count and subprocess time are all capped.
"""
from __future__ import annotations

import csv
import hashlib
import math
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

# ----------------------------------------------------------------------------- IoC extraction
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_HASH = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
_URL = re.compile(r"https?://[^\s'\"<>|;]+", re.I)


def extract_iocs(text: str) -> dict[str, list[str]]:
    """Pull IPs, hashes, URLs and URL domains out of free text (deduplicated, capped)."""
    urls = sorted(set(_URL.findall(text)))[:20]
    domains = sorted({urlparse(u).hostname or "" for u in urls} - {""})
    return {
        "ips": sorted(set(_IPV4.findall(text)))[:20],
        "hashes": sorted({h.lower() for h in _HASH.findall(text)})[:20],
        "urls": urls,
        "domains": domains[:20],
    }


# ----------------------------------------------------------------------------- local threat feed
class ThreatFeed:
    """Case-insensitive lookup over local CSV feeds.

    Expected columns: ``indicator,type,threat,confidence,source,first_seen``.
    Files are re-read automatically when their mtime changes, so feed updates
    (cron / MISP export / ``git pull``) need no restart.
    """

    def __init__(self, directory: Path) -> None:
        self._dir = directory
        self._index: dict[str, dict[str, str]] = {}
        self._stamp: tuple[tuple[str, int], ...] = ()

    def _refresh(self) -> None:
        files = sorted(self._dir.glob("*.csv"))
        stamp = tuple((f.name, f.stat().st_mtime_ns) for f in files)
        if stamp == self._stamp:
            return
        index: dict[str, dict[str, str]] = {}
        for f in files:
            with f.open(newline="", encoding="utf-8", errors="replace") as fh:
                for row in csv.DictReader(fh):
                    key = (row.get("indicator") or "").strip().lower()
                    if key:
                        index[key] = {k: (v or "")[:200] for k, v in row.items() if k}
        self._index, self._stamp = index, stamp

    def lookup(self, iocs: dict[str, list[str]]) -> list[dict[str, str]]:
        """Return feed rows matching any extracted indicator."""
        self._refresh()
        hits = []
        for values in iocs.values():
            for v in values:
                if (row := self._index.get(v.lower())):
                    hits.append(row)
        return hits

    @property
    def size(self) -> int:
        self._refresh()
        return len(self._index)


# ----------------------------------------------------------------------------- static triage
_MAGIC = {b"MZ": "PE/Windows executable", b"\x7fELF": "ELF executable", b"PK\x03\x04": "ZIP/OOXML/JAR",
          b"%PDF": "PDF", b"#!": "script (shebang)", b"\xd0\xcf\x11\xe0": "OLE2 (legacy Office)"}

_SUSPICIOUS = {
    r"powershell(?:\.exe)?\s+.*-e(?:nc|ncodedcommand)": "encoded PowerShell",
    r"/dev/tcp/": "bash reverse-shell primitive",
    r"\bnc(?:at)?\b.*\s-e\s": "netcat command execution",
    r"base64\s+(?:-d|--decode)": "base64 decode-and-run pattern",
    r"(?:curl|wget)\s+[^|\n]*\|\s*(?:ba)?sh": "download-and-execute",
    r"LD_PRELOAD": "userland rootkit / hooking",
    r"authorized_keys": "SSH persistence",
    r"(?:VirtualAlloc|WriteProcessMemory|CreateRemoteThread)": "process-injection API",
    r"\bcrontab\b|/etc/cron": "cron persistence",
    r"(?i:mimikatz|sekurlsa|lsass)": "credential dumping",
    r"chmod\s+(?:\+x|[0-7]*7[0-7]*)\s": "permission change on dropped file",
}


def _within(root: Path, candidate: Path) -> bool:
    try:
        candidate.resolve(strict=True).relative_to(root.resolve())
        return True
    except (ValueError, FileNotFoundError, OSError):
        return False


def static_triage(path: str, evidence_root: Path, max_bytes: int = 25_000_000) -> dict[str, Any]:
    """Hash, entropy, magic, strings and suspicious-pattern scan of a file. Never executes it."""
    p = Path(path)
    if not p.is_absolute():
        p = evidence_root / p
    if not _within(evidence_root, p):
        return {"path": path, "error": "path outside evidence directory or missing"}
    data = p.resolve().read_bytes()[:max_bytes]
    counts = Counter(data)
    entropy = -sum((c / len(data)) * math.log2(c / len(data)) for c in counts.values()) if data else 0.0
    magic = next((v for k, v in _MAGIC.items() if data.startswith(k)), "unknown")
    strings = [s.decode("ascii") for s in re.findall(rb"[\x20-\x7e]{6,}", data)][:20000]
    blob = "\n".join(strings)
    matches = [f"{label}: {m.group(0)[:120]}" for pat, label in _SUSPICIOUS.items()
               if (m := re.search(pat, blob, re.I))]
    return {
        "path": str(p), "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(), "magic": magic,
        "entropy": round(entropy, 2), "likely_packed_or_encrypted": entropy > 7.2,
        "suspicious_patterns": matches[:15], "strings_sample": [s[:120] for s in strings[:40]],
        "iocs_in_strings": extract_iocs(blob),
    }


# ----------------------------------------------------------------------------- memory forensics
_VOL_PLUGINS = {
    "linux": ["linux.pslist.PsList", "linux.bash.Bash", "linux.sockstat.Sockstat"],
    "windows": ["windows.pslist.PsList", "windows.netscan.NetScan", "windows.malfind.Malfind"],
}


def volatility_triage(path: str, os_hint: str, evidence_root: Path, timeout_s: int = 180) -> dict[str, Any]:
    """Run a fixed allow-list of read-only Volatility 3 plugins against a memory image."""
    exe = shutil.which("vol") or shutil.which("vol.py") or shutil.which("volatility3")
    p = Path(path) if Path(path).is_absolute() else evidence_root / path
    if exe is None:
        return {"path": path, "available": False, "note": "Volatility 3 not installed (pip install volatility3)"}
    if not _within(evidence_root, p):
        return {"path": path, "available": True, "error": "path outside evidence directory or missing"}
    out: dict[str, str] = {}
    for plugin in _VOL_PLUGINS.get(os_hint, _VOL_PLUGINS["linux"]):
        try:
            r = subprocess.run([exe, "-q", "-f", str(p.resolve()), plugin], capture_output=True, text=True,
                               timeout=timeout_s, check=False)
            out[plugin] = (r.stdout or r.stderr)[:3500]
        except subprocess.TimeoutExpired:
            out[plugin] = "timeout"
    return {"path": str(p), "available": True, "plugins": out}
