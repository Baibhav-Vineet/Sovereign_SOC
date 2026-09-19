"""Deterministic voting logic.

Kept free of LLM calls and I/O so it is trivially unit-testable and auditable:
the Director *reports* the consensus, it never gets to invent it.

Rules
-----
1. Abstentions (agent crashed / timed out) do not count as votes.
2. Quorum: at least ``quorum`` valid votes, otherwise the outcome is *inconclusive*
   and is escalated to the CEO (fail-safe: never auto-close on missing data).
3. Score = confidence-weighted mean of verdict values (SAFE=0, SUSPICIOUS=.5, MALICIOUS=1),
   using per-role weights. >= 0.70 MALICIOUS, >= 0.35 SUSPICIOUS, else SAFE.
4. Minority report: a single MALICIOUS vote with confidence >= 0.85 floors the
   consensus at SUSPICIOUS, so a strong lone dissenter cannot be averaged away.
5. Anything other than a clean SAFE goes to the CEO.
"""
from __future__ import annotations

from pydantic import BaseModel

from .schemas import AgentVote, Verdict

SCORE = {Verdict.SAFE: 0.0, Verdict.SUSPICIOUS: 0.5, Verdict.MALICIOUS: 1.0}
WEIGHTS = {"SOC Analyst": 1.0, "Threat Intel": 1.2, "DFIR Expert": 1.2, "Red Team": 0.8}
MALICIOUS_AT, SUSPICIOUS_AT, MINORITY_CONF = 0.70, 0.35, 0.85


class ConsensusResult(BaseModel):
    verdict: Verdict
    score: float
    quorum_met: bool
    valid_votes: int
    expected_votes: int
    counts: dict[str, int]
    unanimous: bool
    minority_report: list[str]
    dissenters: list[str]
    requires_ceo: bool
    rationale: str


def tally_votes(votes: list[AgentVote], expected: int = 4, quorum: int = 3) -> ConsensusResult:
    """Compute the consensus verdict from independent specialist votes."""
    valid = [v for v in votes if not v.abstained]
    counts = {x.value: sum(1 for v in valid if v.verdict == x) for x in Verdict}
    if len(valid) < quorum:
        return ConsensusResult(
            verdict=Verdict.SUSPICIOUS, score=0.0, quorum_met=False, valid_votes=len(valid),
            expected_votes=expected, counts=counts, unanimous=False, minority_report=[], dissenters=[],
            requires_ceo=True,
            rationale=f"Quorum not met ({len(valid)}/{expected} valid votes); escalating for human review.")

    num = den = 0.0
    for v in valid:
        w = WEIGHTS.get(v.agent, 1.0) * max(v.confidence, 0.05)
        num += w * SCORE[v.verdict]
        den += w
    score = num / den
    verdict = (Verdict.MALICIOUS if score >= MALICIOUS_AT
               else Verdict.SUSPICIOUS if score >= SUSPICIOUS_AT else Verdict.SAFE)

    minority = [v.agent for v in valid if v.verdict == Verdict.MALICIOUS and v.confidence >= MINORITY_CONF]
    if minority and verdict == Verdict.SAFE:
        verdict = Verdict.SUSPICIOUS

    dissenters = [v.agent for v in valid if v.verdict != verdict]
    unanimous = len({v.verdict for v in valid}) == 1
    rationale = (f"Confidence-weighted score {score:.2f} over {len(valid)}/{expected} votes "
                 f"(S:{counts['SAFE']} / ?:{counts['SUSPICIOUS']} / M:{counts['MALICIOUS']}).")
    if minority:
        rationale += f" Minority report from {', '.join(minority)} (high-confidence MALICIOUS)."
    return ConsensusResult(
        verdict=verdict, score=round(score, 3), quorum_met=True, valid_votes=len(valid), expected_votes=expected,
        counts=counts, unanimous=unanimous, minority_report=minority, dissenters=dissenters,
        requires_ceo=verdict != Verdict.SAFE, rationale=rationale)
