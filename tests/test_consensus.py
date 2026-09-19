from soc.consensus import tally_votes
from soc.schemas import AgentVote, Verdict


def vote(agent: str, verdict: Verdict, conf: float = 0.8, abstained: bool = False) -> AgentVote:
    return AgentVote(agent=agent, verdict=verdict, confidence=conf, reasoning="x", abstained=abstained)


def test_unanimous_safe_auto_closes():
    r = tally_votes([vote(a, Verdict.SAFE) for a in ("SOC Analyst", "Threat Intel", "DFIR Expert", "Red Team")])
    assert r.verdict == Verdict.SAFE and r.unanimous and not r.requires_ceo


def test_majority_malicious_escalates():
    r = tally_votes([vote("SOC Analyst", Verdict.MALICIOUS), vote("Threat Intel", Verdict.MALICIOUS, 0.9),
                     vote("DFIR Expert", Verdict.SUSPICIOUS), vote("Red Team", Verdict.MALICIOUS)])
    assert r.verdict == Verdict.MALICIOUS and r.requires_ceo and r.dissenters == ["DFIR Expert"]


def test_quorum_failure_is_never_auto_closed():
    r = tally_votes([vote("SOC Analyst", Verdict.SAFE), vote("Threat Intel", Verdict.SAFE),
                     vote("DFIR Expert", Verdict.SAFE, 0.0, abstained=True), vote("Red Team", Verdict.SAFE, 0.0, abstained=True)])
    assert not r.quorum_met and r.requires_ceo


def test_lone_high_confidence_malicious_cannot_be_averaged_away():
    r = tally_votes([vote("SOC Analyst", Verdict.SAFE, 0.6), vote("Threat Intel", Verdict.SAFE, 0.5),
                     vote("DFIR Expert", Verdict.MALICIOUS, 0.95), vote("Red Team", Verdict.SAFE, 0.6)])
    assert r.minority_report == ["DFIR Expert"] and r.verdict != Verdict.SAFE and r.requires_ceo
