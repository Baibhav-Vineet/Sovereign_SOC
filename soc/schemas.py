"""Typed contracts shared by every component.

Two rules drive this module:

* LLM output is *always* parsed into one of these models. Free text never
  reaches the execution layer.
* Fields the LLM must not control (agent name, action id, latency ...) live on
  the *system-side* subclass, not on the ``*Out`` / ``*Draft`` model the LLM sees.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field, field_validator


def utcnow() -> datetime:
    """Timezone-aware UTC now."""
    return datetime.now(timezone.utc)


class Verdict(str, Enum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"


VERDICT_RANK = {Verdict.SAFE: 0, Verdict.SUSPICIOUS: 1, Verdict.MALICIOUS: 2}


# --------------------------------------------------------------------------- events
class Artifact(BaseModel):
    """A forensic artifact attached to an event (path is resolved under the evidence dir)."""

    kind: Literal["file", "memory_dump", "hash"] = "file"
    path: str | None = None
    sha256: str | None = None
    note: str = ""


class SecurityEvent(BaseModel):
    """Normalised event produced by the ingestion layer."""

    event_id: str
    timestamp: datetime = Field(default_factory=utcnow)
    source: str = "unknown"
    host: str = "unknown"
    os: Literal["linux", "windows", "unknown"] = "unknown"
    raw: str
    src_ip: str | None = None
    user: str | None = None
    artifacts: list[Artifact] = Field(default_factory=list)
    heuristic_score: int = 0
    heuristic_tags: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------- votes
class VoteOut(BaseModel):
    """What a voting specialist is allowed to say (LLM-facing schema)."""

    verdict: Verdict
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str
    key_indicators: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    predicted_next_moves: list[str] = Field(default_factory=list)

    @field_validator("reasoning")
    @classmethod
    def _trim_reasoning(cls, v: str) -> str:
        return v[:1500]

    @field_validator("key_indicators", "mitre_techniques", "predicted_next_moves")
    @classmethod
    def _trim_lists(cls, v: list[str]) -> list[str]:
        return [x[:300] for x in v[:8]]


class AgentVote(VoteOut):
    """A vote as recorded by the system (adds provenance)."""

    agent: str
    model: str = ""
    latency_ms: int = 0
    abstained: bool = False


class MalwareReport(BaseModel):
    """Non-voting consultant output from the Malware Analyst."""

    family_guess: str = "unknown"
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    capabilities: list[str] = Field(default_factory=list)
    execution_flow: list[str] = Field(default_factory=list)
    iocs: list[str] = Field(default_factory=list)
    summary: str = ""


# --------------------------------------------------------------------------- actions
class ActionKind(str, Enum):
    BLOCK_IP = "block_ip"
    DISABLE_ACCOUNT = "disable_account"
    KILL_PROCESS = "kill_process"
    QUARANTINE_FILE = "quarantine_file"
    MONITOR = "monitor"


class ProposedActionDraft(BaseModel):
    """An action as proposed by the Director LLM (untrusted until validated)."""

    kind: ActionKind
    target: str = Field(description="IP address, username, PID, absolute path, or watch note")
    rationale: str
    risk_if_wrong: str = ""


class ProposedAction(ProposedActionDraft):
    """A validated, fingerprinted action staged for CEO approval."""

    action_id: str
    incident_id: str
    reversible: bool
    rollback_hint: str = ""
    preview: str = ""  # exact command / operation that would run


class ExecutionResult(BaseModel):
    action_id: str
    status: Literal["dry_run", "executed", "failed", "skipped"]
    detail: str = ""
    at: datetime = Field(default_factory=utcnow)


# --------------------------------------------------------------------------- director
class DirectorReportDraft(BaseModel):
    """Director's synthesis (LLM-facing schema)."""

    title: str
    severity: Literal["low", "medium", "high", "critical"]
    executive_summary: str
    attack_narrative: str
    campaign_assessment: str = ""
    recommended_actions: list[ProposedActionDraft] = Field(default_factory=list)
    open_questions: list[str] = Field(default_factory=list)
