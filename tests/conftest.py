"""Offline test harness: a deterministic fake model stands in for Ollama."""
from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest

from soc.graph import Runtime, build_runtime
from soc.config import Settings
from soc.llm import LLMError
from soc.schemas import (DirectorReportDraft, MalwareReport, ProposedActionDraft, VoteOut, Verdict)

ROOT = Path(__file__).resolve().parents[1]


class FakeLLM:
    """Implements the LocalLLM surface. Behaviour is steered by class attributes."""

    verdicts: dict[str, tuple[Verdict, float]] = {}
    fail_roles: set[str] = set()

    def structured(self, *, model: str, system: str, user: str, schema: type, **_: Any) -> Any:
        role = "Director" if schema is DirectorReportDraft else next(
            (r for r in ("SOC Analyst", "Threat Intelligence", "DFIR", "Offensive", "Malware") if r in system), "?")
        if role in self.fail_roles:
            raise LLMError("simulated model failure")
        if schema is VoteOut:
            verdict, conf = self.verdicts.get(role, (Verdict.MALICIOUS, 0.9))
            return VoteOut(verdict=verdict, confidence=conf, reasoning=f"{role} fake reasoning",
                           key_indicators=["203.0.113.45"], mitre_techniques=["T1110"],
                           predicted_next_moves=["escalate to root", "pivot to db01"] if role == "Offensive" else [])
        if schema is MalwareReport:
            return MalwareReport(family_guess="dropper", confidence=0.6, summary="inert demo script")
        if schema is DirectorReportDraft:
            return DirectorReportDraft(
                title="Brute-force compromise on web01", severity="critical", executive_summary="Account deploy compromised.",
                attack_narrative="Brute force -> login -> dropper.",
                recommended_actions=[
                    ProposedActionDraft(kind="block_ip", target="203.0.113.45", rationale="attacker", risk_if_wrong="blocks a customer"),
                    ProposedActionDraft(kind="block_ip", target="127.0.0.1", rationale="hallucinated gateway"),
                    ProposedActionDraft(kind="disable_account", target="root", rationale="bad idea"),
                    ProposedActionDraft(kind="kill_process", target="4242", rationale="dropper pid"),
                ])
        raise AssertionError(f"unexpected schema {schema}")

    def text(self, **_: Any) -> str:
        return "Fake Director answer."

    def embed(self, model: str, texts: list[str]) -> list[list[float]]:
        return [[b / 255 for b in hashlib.sha256(t.encode()).digest()[:8]] for t in texts]

    def health(self, required: list[str]) -> dict[str, Any]:
        return {"up": True, "models": required, "missing": []}


@pytest.fixture()
def rt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Runtime:
    (tmp_path / "evidence").mkdir()
    shutil.copy(ROOT / "data/evidence/dropper_sample.sh", tmp_path / "evidence")
    (tmp_path / "feeds").mkdir()
    shutil.copy(ROOT / "data/threat_feeds/demo_iocs.csv", tmp_path / "feeds")
    for k, v in {"SOC_DATA_DIR": str(tmp_path / "var"), "SOC_EVIDENCE_DIR": str(tmp_path / "evidence"),
                 "SOC_FEEDS_DIR": str(tmp_path / "feeds"), "QDRANT_URL": ":memory:",
                 "SOC_APPROVAL_KEY": "unit-test-key", "SOC_EXECUTION_MODE": "dry_run"}.items():
        monkeypatch.setenv(k, v)
    FakeLLM.verdicts, FakeLLM.fail_roles = {}, set()
    return build_runtime(Settings.from_env(), llm=FakeLLM())  # type: ignore[arg-type]
