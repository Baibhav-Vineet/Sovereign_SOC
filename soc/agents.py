"""The specialist employees of the agency.

Each agent is a LangGraph *node*: ``run(state) -> partial state update``. All four
voters receive the same evidence bundle plus a role-specific extra (threat-feed hits
for Threat Intel, static/memory forensics for DFIR ...) and vote *independently* -
no agent sees another's vote, which is what makes the tally meaningful.

Failure model: an agent that crashes, times out or returns invalid JSON *abstains*
(recorded, logged, surfaced on the dashboard) instead of poisoning the tally.
"""
from __future__ import annotations

import json
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from . import prompts
from .config import Settings
from .llm import LocalLLM
from .memory import VectorMemory
from .schemas import AgentVote, MalwareReport, Verdict, VoteOut
from .state import SOCState
from .store import Store
from .tools import ThreatFeed, extract_iocs, static_triage, volatility_triage


@dataclass
class AgentDeps:
    """Everything an agent may touch. Passed explicitly - no globals."""

    settings: Settings
    llm: LocalLLM
    store: Store
    memory: VectorMemory
    feed: ThreatFeed


def _fmt(obj: Any, limit: int = 6000) -> str:
    return json.dumps(obj, indent=1, default=str)[:limit]


def _event_view(event: dict[str, Any]) -> dict[str, Any]:
    return {**event, "raw": str(event.get("raw", ""))[:3000]}


class SpecialistAgent(ABC):
    """Base class: builds the prompt, calls the local model, records the vote."""

    name: str
    title: str
    system_prompt: str
    votes: bool = True

    def __init__(self, deps: AgentDeps) -> None:
        self.deps = deps

    def announce(self) -> None:
        """Register this agent on the status board (called once by the daemon)."""
        self.deps.store.set_agent_status(self.name, "idle", "Standing by", title=self.title)

    @property
    def model(self) -> str:
        return self.deps.settings.model_specialist

    def base_context(self, state: SOCState) -> str:
        """Evidence shared by all specialists."""
        return "\n\n".join([
            "EVENT:\n" + prompts.wrap_untrusted("event", _fmt(_event_view(state["event"]))),
            "LOCAL SOC MEMORY (entity history, related incidents, semantic recall):\n"
            + prompts.wrap_untrusted("memory", _fmt(state.get("memory_context", {}), 4000)),
        ])

    @abstractmethod
    def extra_context(self, state: SOCState) -> str:
        """Role-specific evidence appended to the prompt."""

    def _busy(self, state: SOCState, task: str) -> None:
        self.deps.store.set_agent_status(self.name, "working", task, state["incident_id"], title=self.title)

    def _idle(self, error: str = "") -> None:
        self.deps.store.set_agent_status(self.name, "error" if error else "idle",
                                         "Last task failed" if error else "Standing by", "", self.title, error)

    def run(self, state: SOCState) -> dict[str, Any]:
        """LangGraph node entrypoint - returns a partial state update containing one vote."""
        incident_id = state["incident_id"]
        self._busy(state, f"Independent review of {incident_id}")
        t0 = time.monotonic()
        try:
            user = self.base_context(state) + "\n\n" + self.extra_context(state)
            out = self.deps.llm.structured(model=self.model, system=self.system_prompt, user=user, schema=VoteOut)
            vote = AgentVote(agent=self.name, model=self.model, latency_ms=int((time.monotonic() - t0) * 1000),
                             **out.model_dump())
            self.deps.store.audit(incident_id, self.name, "vote", f"{vote.verdict.value} ({vote.confidence:.2f})")
            self._idle()
            return {"votes": [vote.model_dump(mode="json")]}
        except Exception as exc:  # deliberately broad: one agent must never crash the graph
            msg = f"{self.name} abstained on {incident_id}: {type(exc).__name__}: {exc}"
            self.deps.store.log("ERROR", self.name, msg)
            self.deps.store.audit(incident_id, self.name, "abstain", str(exc)[:500])
            self._idle(error=str(exc)[:300])
            abstain = AgentVote(agent=self.name, model=self.model, verdict=Verdict.SUSPICIOUS, confidence=0.0,
                                reasoning=f"ABSTAINED: {exc}"[:500], abstained=True)
            return {"votes": [abstain.model_dump(mode="json")], "errors": [msg]}


# ----------------------------------------------------------------------------- voters
class SOCAnalystAgent(SpecialistAgent):
    name, title, system_prompt = "SOC Analyst", "Frontline Responder", prompts.SOC_ANALYST

    def extra_context(self, state: SOCState) -> str:
        ev = state["event"]
        return (f"INGESTION HEURISTICS (untrusted-input independent): score={ev.get('heuristic_score')} "
                f"tags={ev.get('heuristic_tags')}\nTASK: Triage this event and cast your vote.")


class ThreatIntelAgent(SpecialistAgent):
    name, title, system_prompt = "Threat Intel", "Threat Intelligence Analyst", prompts.THREAT_INTEL

    def extra_context(self, state: SOCState) -> str:
        ev = state["event"]
        blob = " ".join([ev.get("raw", ""), ev.get("src_ip") or "",
                         *[a.get("sha256") or "" for a in ev.get("artifacts", [])]])
        iocs = extract_iocs(blob)
        hits = self.deps.feed.lookup(iocs)
        return ("EXTRACTED IOCS:\n" + _fmt(iocs, 1500) + f"\nLOCAL THREAT-FEED MATCHES ({self.deps.feed.size} indicators loaded):\n"
                + prompts.wrap_untrusted("feed", _fmt(hits, 2500)) + "\nTASK: Correlate and cast your vote.")


class DFIRAgent(SpecialistAgent):
    name, title, system_prompt = "DFIR Expert", "Digital Forensics & Incident Response", prompts.DFIR

    def extra_context(self, state: SOCState) -> str:
        ev, s = state["event"], self.deps.settings
        findings: list[dict[str, Any]] = []
        for art in ev.get("artifacts", [])[:3]:
            if art.get("kind") == "file" and art.get("path"):
                findings.append(static_triage(art["path"], s.evidence_dir))
            elif art.get("kind") == "memory_dump" and art.get("path"):
                findings.append(volatility_triage(art["path"], ev.get("os", "linux"), s.evidence_dir))
            elif art.get("sha256"):
                findings.append({"hash": art["sha256"], "feed": self.deps.feed.lookup({"hashes": [art["sha256"]]})})
        body = prompts.wrap_untrusted("forensics", _fmt(findings, 7000)) if findings else "NO ARTIFACTS SUPPLIED."
        return "FORENSIC FINDINGS:\n" + body + "\nTASK: Reconstruct what happened and cast your vote."


class RedTeamAgent(SpecialistAgent):
    name, title, system_prompt = "Red Team", "Offensive Security Specialist", prompts.HACKER

    def extra_context(self, state: SOCState) -> str:
        return "TASK: Assess the intrusion from the attacker's side, predict the next lateral move, and cast your vote."


# ----------------------------------------------------------------------------- consultant (non-voting)
class MalwareAnalystAgent(SpecialistAgent):
    name, title, system_prompt = "Malware Analyst", "Reverse Engineering (static)", prompts.MALWARE
    votes = False

    def extra_context(self, state: SOCState) -> str:  # unused: run() is overridden
        return ""

    def run(self, state: SOCState) -> dict[str, Any]:
        ev, s = state["event"], self.deps.settings
        files = [a for a in ev.get("artifacts", []) if a.get("kind") == "file" and a.get("path")][:2]
        if not files:
            return {"malware_report": {"skipped": True, "summary": "No file artifacts attached to this event."}}
        self._busy(state, "Static analysis of payload")
        try:
            triage = [static_triage(a["path"], s.evidence_dir) for a in files]
            user = ("STATIC TRIAGE:\n" + prompts.wrap_untrusted("sample", _fmt(triage, 8000))
                    + "\nTASK: Produce the MalwareReport JSON.")
            report = self.deps.llm.structured(model=self.model, system=self.system_prompt, user=user,
                                              schema=MalwareReport)
            self.deps.store.audit(state["incident_id"], self.name, "report", report.family_guess)
            self._idle()
            return {"malware_report": report.model_dump(mode="json")}
        except Exception as exc:
            msg = f"{self.name} failed on {state['incident_id']}: {type(exc).__name__}: {exc}"
            self.deps.store.log("ERROR", self.name, msg)
            self._idle(error=str(exc)[:300])
            return {"malware_report": {"skipped": True, "summary": f"Analysis failed: {exc}"[:300]}, "errors": [msg]}
