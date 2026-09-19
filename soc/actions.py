"""Zero-trust execution layer.

The LLM never emits a command. It emits a ``ProposedActionDraft`` (kind + target);
this module then:

1. **Validates** the target against strict per-kind rules and protected lists
   (so a hallucinated or injected ``block_ip 10.0.0.1`` for the gateway is dropped).
2. **Applies verdict policy** (irreversible actions need a MALICIOUS consensus).
3. **Fingerprints** the action (``ACT-`` + SHA-256 of incident/kind/target) so the
   approved object cannot differ from the one shown to the CEO.
4. **Builds the argv itself** from templates - ``shell=False`` always.
5. **Verifies an HMAC** over the CEO's approval before anything runs.
6. Defaults to **dry-run**; live mode is an explicit environment opt-in.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import pwd
import re
import shutil
import subprocess
from pathlib import Path

from .config import Settings
from .schemas import (ActionKind, ExecutionResult, ProposedAction, ProposedActionDraft, Verdict,
                      VERDICT_RANK)

_USERNAME = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_PROTECTED_PATHS = ("/bin", "/sbin", "/usr", "/lib", "/lib64", "/etc", "/boot", "/proc", "/sys", "/dev", "/var/lib/dpkg")

# Minimum consensus verdict required before an action kind may even be proposed.
POLICY: dict[ActionKind, Verdict] = {
    ActionKind.MONITOR: Verdict.SUSPICIOUS,
    ActionKind.BLOCK_IP: Verdict.SUSPICIOUS,
    ActionKind.DISABLE_ACCOUNT: Verdict.SUSPICIOUS,
    ActionKind.QUARANTINE_FILE: Verdict.SUSPICIOUS,
    ActionKind.KILL_PROCESS: Verdict.MALICIOUS,
}


class ActionRejected(ValueError):
    """Raised when a proposed action fails validation or policy."""


# ----------------------------------------------------------------------------- fingerprint & approval
def action_fingerprint(incident_id: str, kind: str, target: str) -> str:
    """Stable id binding an action to its incident, kind and exact target."""
    blob = json.dumps([incident_id, kind, target], separators=(",", ":")).encode()
    return "ACT-" + hashlib.sha256(blob).hexdigest()[:16].upper()


def sign_approval(key: bytes, incident_id: str, approved_ids: list[str]) -> str:
    """HMAC-SHA256 over the incident and the sorted approved action ids."""
    msg = json.dumps([incident_id, sorted(approved_ids)]).encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def verify_approval(key: bytes, incident_id: str, approved_ids: list[str], signature: str) -> bool:
    """Constant-time verification of a CEO approval signature."""
    return hmac.compare_digest(sign_approval(key, incident_id, approved_ids), signature or "")


# ----------------------------------------------------------------------------- validation
def _validate_target(kind: ActionKind, target: str, s: Settings) -> tuple[list[str] | None, str, bool, str]:
    """Return (argv, preview-target, reversible, rollback_hint) or raise ActionRejected."""
    target = target.strip()
    if kind == ActionKind.BLOCK_IP:
        try:
            ip = ipaddress.ip_address(target)
        except ValueError as exc:
            raise ActionRejected(f"'{target}' is not an IP address") from exc
        if (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local
                or str(ip) in s.protected_ips):
            raise ActionRejected(f"{ip} is protected/non-routable and cannot be blocked")
        return (["ufw", "insert", "1", "deny", "from", str(ip), "to", "any"], str(ip), True,
                f"ufw delete deny from {ip} to any")
    if kind == ActionKind.DISABLE_ACCOUNT:
        if not _USERNAME.match(target) or target in s.protected_accounts:
            raise ActionRejected(f"account '{target}' is invalid or protected")
        try:
            if pwd.getpwnam(target).pw_uid == 0:
                raise ActionRejected("uid 0 accounts can never be disabled")
        except KeyError:
            pass  # account may exist only on the monitored host; the live executor re-checks
        return (["usermod", "--lock", target], target, True, f"usermod --unlock {target}")
    if kind == ActionKind.KILL_PROCESS:
        if not target.isdigit() or not (2 <= int(target) <= 4_194_304) or int(target) == os.getpid():
            raise ActionRejected(f"'{target}' is not an acceptable PID")
        return (["kill", "-TERM", target], target, False, "irreversible (PID reuse risk - verify with `ps` first)")
    if kind == ActionKind.QUARANTINE_FILE:
        p = Path(target)
        if not p.is_absolute() or ".." in p.parts:
            raise ActionRejected("quarantine target must be an absolute, normalised path")
        if any(str(p) == d or str(p).startswith(d + "/") for d in _PROTECTED_PATHS):
            raise ActionRejected(f"{p} is inside a protected system path")
        return (None, str(p), True, "restore from quarantine sidecar JSON (original path + mode recorded)")
    if kind == ActionKind.MONITOR:
        return (None, target[:200], True, "remove from watchlist")
    raise ActionRejected(f"unsupported action kind {kind}")


def validate_draft(draft: ProposedActionDraft, incident_id: str, consensus: Verdict, s: Settings) -> ProposedAction:
    """Turn an untrusted LLM draft into a validated, fingerprinted ProposedAction."""
    if VERDICT_RANK[consensus] < VERDICT_RANK[POLICY[draft.kind]]:
        raise ActionRejected(f"{draft.kind.value} requires a {POLICY[draft.kind].value} consensus")
    argv, tgt, reversible, rollback = _validate_target(draft.kind, draft.target, s)
    preview = " ".join([*s.privilege_prefix, *argv]) if argv else f"{draft.kind.value}: {tgt}"
    return ProposedAction(
        **{**draft.model_dump(), "target": tgt}, action_id=action_fingerprint(incident_id, draft.kind.value, tgt),
        incident_id=incident_id, reversible=reversible, rollback_hint=rollback, preview=preview)


# ----------------------------------------------------------------------------- execution
class ActionExecutor:
    """Runs approved actions. Dry-run unless ``SOC_EXECUTION_MODE=live``."""

    def __init__(self, settings: Settings) -> None:
        self.s = settings

    def execute(self, action: ProposedAction) -> ExecutionResult:
        """Execute (or simulate) one already-approved, already-validated action."""
        try:
            # Re-validate at the last possible moment (defence in depth against state tampering).
            argv, tgt, _, _ = _validate_target(action.kind, action.target, self.s)
            if action_fingerprint(action.incident_id, action.kind.value, tgt) != action.action_id:
                return ExecutionResult(action_id=action.action_id, status="failed", detail="fingerprint mismatch")
        except ActionRejected as exc:
            return ExecutionResult(action_id=action.action_id, status="failed", detail=f"re-validation: {exc}")

        if action.kind == ActionKind.MONITOR:
            return ExecutionResult(action_id=action.action_id, status="executed", detail=f"watchlisted: {tgt}")
        if self.s.execution_mode != "live":
            return ExecutionResult(action_id=action.action_id, status="dry_run", detail=f"WOULD RUN: {action.preview}")
        if action.kind == ActionKind.QUARANTINE_FILE:
            return self._quarantine(action, Path(tgt))
        assert argv is not None
        cmd = [*self.s.privilege_prefix, *argv] if os.geteuid() != 0 else argv
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False, shell=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ExecutionResult(action_id=action.action_id, status="failed", detail=str(exc)[:300])
        ok = r.returncode == 0
        return ExecutionResult(action_id=action.action_id, status="executed" if ok else "failed",
                               detail=(r.stdout + r.stderr).strip()[:300] or f"rc={r.returncode}")

    def _quarantine(self, action: ProposedAction, path: Path) -> ExecutionResult:
        """Move the file into the quarantine vault (mode 000) and write a restore sidecar."""
        try:
            real = path.resolve(strict=True)
            if any(str(real).startswith(d + "/") for d in _PROTECTED_PATHS):
                raise ActionRejected("resolved path is inside a protected system path")
            digest = hashlib.sha256(real.read_bytes()).hexdigest()
            dest = self.s.quarantine_dir / f"{digest[:16]}_{real.name}.quarantine"
            meta = {"original_path": str(real), "mode": oct(real.stat().st_mode & 0o7777), "sha256": digest,
                    "action_id": action.action_id}
            shutil.move(str(real), dest)
            os.chmod(dest, 0o000)
            (dest.with_suffix(".json")).write_text(json.dumps(meta, indent=2))
            return ExecutionResult(action_id=action.action_id, status="executed", detail=f"quarantined -> {dest.name}")
        except (OSError, ActionRejected) as exc:
            return ExecutionResult(action_id=action.action_id, status="failed", detail=str(exc)[:300])
