"""LangGraph state definition.

The state is what the SQLite checkpointer persists after *every* node, so an
investigation survives daemon restarts and a pending CEO approval can wait days.
Fields annotated with ``operator.add`` are reducers: parallel specialists append
to them without clobbering one another.
"""
from __future__ import annotations

import operator
from typing import Annotated, Any, TypedDict


class SOCState(TypedDict, total=False):
    incident_id: str
    event: dict[str, Any]                                   # SecurityEvent.model_dump()
    memory_context: dict[str, Any]                          # entity history, related incidents, semantic recall
    votes: Annotated[list[dict[str, Any]], operator.add]    # AgentVote dicts (fan-in)
    malware_report: dict[str, Any]
    consensus: dict[str, Any]                               # ConsensusResult
    campaign_id: str | None
    report: dict[str, Any]                                  # DirectorReportDraft (+ validated actions)
    report_md: str
    proposed_actions: list[dict[str, Any]]                  # ProposedAction dicts, fingerprinted
    ceo_decision: dict[str, Any]
    execution_results: list[dict[str, Any]]
    status: str
    errors: Annotated[list[str], operator.add]
