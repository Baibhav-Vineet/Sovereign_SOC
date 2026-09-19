"""The Director - orchestrator, tally-keeper, report author and HITL gatekeeper.

Graph nodes provided here (see ``graph.py`` for wiring):

    dispatch -> [specialists in parallel] -> tally -> report -> hitl_gate -> execute -> close
                                                 \\-> close (unanimous SAFE)

Only ``hitl_gate`` may unlock ``execute`` and it does so exclusively through
``langgraph.types.interrupt`` - the graph physically halts, is checkpointed to
SQLite, and resumes only when the dashboard supplies an HMAC-signed decision.
"""
from __future__ import annotations

import json
from typing import Any

from langgraph.types import interrupt

from . import prompts
from .actions import (ActionExecutor, ActionRejected, action_fingerprint, validate_draft, verify_approval)
from .agents import AgentDeps
from .consensus import ConsensusResult, tally_votes
from .schemas import (AgentVote, DirectorReportDraft, ProposedAction, Verdict, utcnow)
from .state import SOCState
from .tools import extract_iocs

VOTERS = ("SOC Analyst", "Threat Intel", "DFIR Expert", "Red Team")


def event_entities(event: dict[str, Any]) -> list[tuple[str, str]]:
    """Attacker-side entities worth remembering: IPs, file hashes, domains (deduplicated, capped)."""
    iocs = extract_iocs(event.get("raw", ""))
    ents: list[tuple[str, str]] = []
    if event.get("src_ip"):
        ents.append(("ip", event["src_ip"]))
    ents += [("ip", ip) for ip in iocs["ips"] if not ip.startswith("127.")]
    ents += [("hash", h) for h in iocs["hashes"]]
    ents += [("hash", a["sha256"].lower()) for a in event.get("artifacts", []) if a.get("sha256")]
    ents += [("domain", d) for d in iocs["domains"]]
    return list(dict.fromkeys(ents))[:12]


class Director:
    """Head of the agency."""

    name, title = "Director", "Head of Agency"

    def __init__(self, deps: AgentDeps) -> None:
        self.d = deps
        self.executor = ActionExecutor(deps.settings)

    def announce(self) -> None:
        """Register on the status board (daemon only - the dashboard must not reset live status)."""
        self.d.store.set_agent_status(self.name, "idle", "Standing by", title=self.title)

    # ------------------------------------------------------------------ helpers
    def _work(self, task: str, incident_id: str = "") -> None:
        self.d.store.set_agent_status(self.name, "working", task, incident_id, title=self.title)

    def _idle(self) -> None:
        self.d.store.set_agent_status(self.name, "idle", "Standing by", "", self.title)

    # ------------------------------------------------------------------ node: dispatch
    def dispatch(self, state: SOCState) -> dict[str, Any]:
        """Recall history for this event's entities, then release all specialists in parallel."""
        iid, ev = state["incident_id"], state["event"]
        self._work("Recalling memory & dispatching specialists", iid)
        ents = event_entities(ev)
        history = [{"kind": k, "value": v, **h} for k, v in ents if (h := self.d.store.entity_history(k, v))]
        related = self.d.store.related_incidents(ents, exclude=iid)
        similar = self.d.memory.recall(f"{ev.get('raw', '')[:800]} {' '.join(ev.get('heuristic_tags', []))}", exclude=iid)
        self.d.store.update_incident(iid, status="investigating")
        self.d.store.audit(iid, self.name, "dispatch", f"specialists={', '.join(VOTERS)} + Malware Analyst")
        return {"memory_context": {"entity_history": history, "related_incidents": related, "semantic_recall": similar},
                "status": "investigating"}

    # ------------------------------------------------------------------ node: tally
    def tally(self, state: SOCState) -> dict[str, Any]:
        """Deterministic consensus over the specialists' independent votes."""
        iid = state["incident_id"]
        self._work("Tallying votes", iid)
        votes = [AgentVote.model_validate(v) for v in state.get("votes", [])]
        result = tally_votes(votes, expected=len(VOTERS))
        campaign = self.d.store.record_entities(iid, event_entities(state["event"]), result.verdict)
        self.d.store.update_incident(iid, verdict=result.verdict.value, consensus_json=result.model_dump(mode="json"),
                                     campaign_id=campaign)
        self.d.store.audit(iid, self.name, "consensus", result.rationale)
        return {"consensus": result.model_dump(mode="json"), "campaign_id": campaign}

    @staticmethod
    def route_after_tally(state: SOCState) -> str:
        return "report" if state["consensus"]["requires_ceo"] else "close"

    # ------------------------------------------------------------------ node: report
    def write_report(self, state: SOCState) -> dict[str, Any]:
        """LLM-authored narrative + *validated* action proposals; deterministic tables."""
        iid, s = state["incident_id"], self.d.settings
        self._work("Writing investigative report", iid)
        consensus = ConsensusResult.model_validate(state["consensus"])
        votes = [AgentVote.model_validate(v) for v in state.get("votes", [])]
        errors: list[str] = []
        prompt = "\n\n".join([
            "EVENT:\n" + prompts.wrap_untrusted("event", json.dumps(state["event"], default=str)[:4000]),
            "CONSENSUS (computed by code, authoritative):\n" + consensus.model_dump_json(indent=1),
            "SPECIALIST VOTES:\n" + prompts.wrap_untrusted("votes", json.dumps([v.model_dump(mode="json") for v in votes], indent=1)[:7000]),
            "MALWARE REPORT:\n" + prompts.wrap_untrusted("malware", json.dumps(state.get("malware_report", {}))[:2500]),
            "MEMORY:\n" + prompts.wrap_untrusted("memory", json.dumps(state.get("memory_context", {}), default=str)[:3500]),
            f"CAMPAIGN ID: {state.get('campaign_id')}",
            "TASK: Write the incident report and propose (validated later by code) response actions.",
        ])
        try:
            draft = self.d.llm.structured(model=s.model_director, system=prompts.DIRECTOR_REPORT, user=prompt,
                                          schema=DirectorReportDraft, num_ctx=12288)
        except Exception as exc:
            msg = f"Director report LLM failed for {iid}: {type(exc).__name__}: {exc}"
            self.d.store.log("ERROR", self.name, msg)
            errors.append(msg)
            draft = DirectorReportDraft(
                title=f"Unsummarised {consensus.verdict.value} event on {state['event'].get('host')}",
                severity="high" if consensus.verdict == Verdict.MALICIOUS else "medium",
                executive_summary="The Director model was unavailable; this report was assembled from raw votes only. "
                                  "No response actions were proposed automatically.",
                attack_narrative="See the specialist reasoning below.")

        actions: dict[str, ProposedAction] = {}
        for proposal in draft.recommended_actions[:5]:
            try:
                act = validate_draft(proposal, iid, consensus.verdict, s)
                actions[act.action_id] = act
            except ActionRejected as exc:
                self.d.store.audit(iid, self.name, "action_rejected", f"{proposal.kind.value} {proposal.target!r}: {exc}")
        for act in actions.values():
            self.d.store.stage_action(act.model_dump(mode="json"))

        md = render_report_md(iid, state["event"], draft, consensus, votes, state.get("malware_report", {}),
                              list(actions.values()), state.get("campaign_id"))
        self.d.store.update_incident(iid, status="awaiting_ceo", severity=draft.severity, title=draft.title[:120],
                                     report_md=md)
        self.d.store.audit(iid, self.name, "awaiting_ceo", f"{len(actions)} action(s) staged")
        self._idle()
        return {"report": draft.model_dump(mode="json"), "report_md": md, "status": "awaiting_ceo",
                "proposed_actions": [a.model_dump(mode="json") for a in actions.values()], "errors": errors}

    # ------------------------------------------------------------------ node: HITL gate
    def hitl_gate(self, state: SOCState) -> dict[str, Any]:
        """HARD STOP. The graph is checkpointed here and resumes only with a signed CEO decision.

        Everything before ``interrupt()`` is side-effect free because LangGraph re-executes
        this node from the top on resume.
        """
        iid = state["incident_id"]
        proposed = state.get("proposed_actions", [])
        decision: Any = interrupt({
            "type": "ceo_approval_required", "incident_id": iid,
            "verdict": state["consensus"]["verdict"],
            "actions": [{"action_id": a["action_id"], "kind": a["kind"], "target": a["target"]} for a in proposed],
        })
        if not isinstance(decision, dict):
            decision = {}
        approved = [x for x in decision.get("approved_action_ids", []) if x in {a["action_id"] for a in proposed}]
        valid = verify_approval(self.d.settings.approval_key(), iid, decision.get("approved_action_ids", []),
                                decision.get("signature", ""))
        if not valid:
            approved = []
            msg = f"Approval signature INVALID for {iid}; treating decision as rejection."
            self.d.store.log("CRITICAL", self.name, msg)
            self.d.store.audit(iid, "SYSTEM", "approval_signature_invalid", json.dumps(decision)[:500])
        for a in proposed:
            if a["action_id"] not in approved:
                self.d.store.set_action_status(a["action_id"], "rejected")
        self.d.store.audit(iid, "CEO", "decision", f"approved={approved} note={decision.get('note', '')!r}")
        self.d.store.update_incident(iid, status="executing" if approved else "closing")
        return {"ceo_decision": {"approved_action_ids": approved, "note": decision.get("note", ""),
                                 "signature_valid": valid, "decided_at": utcnow().isoformat()}}

    @staticmethod
    def route_after_gate(state: SOCState) -> str:
        return "execute" if state["ceo_decision"]["approved_action_ids"] else "close"

    # ------------------------------------------------------------------ node: execute
    def execute(self, state: SOCState) -> dict[str, Any]:
        """Run ONLY actions that are approved, unchanged, and still 'pending'."""
        iid = state["incident_id"]
        self._work("Executing CEO-approved actions", iid)
        approved = set(state["ceo_decision"]["approved_action_ids"])
        results: list[dict[str, Any]] = []
        for raw in state.get("proposed_actions", []):
            aid = raw["action_id"]
            row = self.d.store.get_action(aid)
            if aid not in approved or not row or row["status"] != "pending":
                continue
            action = ProposedAction.model_validate(raw)
            if action_fingerprint(action.incident_id, action.kind.value, action.target) != aid:
                self.d.store.set_action_status(aid, "failed", {"detail": "fingerprint mismatch"})
                continue
            self.d.store.set_action_status(aid, "executing")
            res = self.executor.execute(action)
            self.d.store.set_action_status(aid, res.status, res.model_dump(mode="json"))
            self.d.store.audit(iid, self.name, f"execute:{res.status}", f"{action.preview} -> {res.detail}")
            results.append(res.model_dump(mode="json"))
        self._idle()
        return {"execution_results": results}

    # ------------------------------------------------------------------ node: close
    def close(self, state: SOCState) -> dict[str, Any]:
        """Persist the outcome to long-term memory and finalise the incident."""
        iid, ev = state["incident_id"], state["event"]
        if "ceo_decision" not in state:
            final = "closed_auto"
        elif state.get("execution_results"):
            final = "closed_executed"
        elif state.get("proposed_actions"):
            final = "closed_rejected"
        else:
            final = "closed_acknowledged"
        verdict = state.get("consensus", {}).get("verdict", "UNKNOWN")
        summary = (state.get("report") or {}).get("executive_summary", "")
        self.d.memory.remember(iid, f"{ev.get('raw', '')[:600]}\nVERDICT {verdict}. {summary}",
                               {"verdict": verdict, "campaign": state.get("campaign_id"), "host": ev.get("host")})
        self.d.store.update_incident(iid, status=final)
        self.d.store.audit(iid, self.name, "closed", final)
        self._idle()
        return {"status": final}

    # ------------------------------------------------------------------ conversation with the CEO
    def ask(self, question: str, incident_id: str | None = None) -> str:
        """Conversational interface: answers from incident data + entity memory + semantic recall."""
        scope = incident_id or "global"
        store = self.d.store
        parts: list[str] = []
        if incident_id and (inc := store.get_incident(incident_id)):
            parts.append("INCIDENT REPORT:\n" + prompts.wrap_untrusted("report", inc.get("report_md") or "(no report yet)", 6000))
        iocs = extract_iocs(question)
        entity_notes = [{"kind": kind, "value": v, **h}
                        for key, kind in (("ips", "ip"), ("hashes", "hash"), ("domains", "domain"))
                        for v in iocs[key] if (h := store.entity_history(kind, v))]
        if entity_notes:
            parts.append("ENTITY MEMORY:\n" + json.dumps(entity_notes, default=str)[:2000])
        recall = self.d.memory.recall(question, k=3)
        if recall:
            parts.append("SIMILAR PAST INCIDENTS:\n" + prompts.wrap_untrusted("memory", json.dumps(recall)[:2000]))
        parts.append("CAMPAIGNS:\n" + json.dumps(store.list_campaigns()[:5], default=str))
        history = [{"role": h["role"], "content": h["content"]} for h in store.chat_history(scope, 10)]
        messages = [*history, {"role": "user", "content": "\n\n".join(parts) + f"\n\nCEO QUESTION: {question}"}]
        self._work("Answering the CEO", incident_id or "")
        try:
            answer = self.d.llm.text(model=self.d.settings.model_director, system=prompts.DIRECTOR_CHAT, messages=messages)
        except Exception as exc:
            answer = f"I could not reach the local model: {exc}"
            store.log("ERROR", self.name, "chat failed", str(exc))
        self._idle()
        store.add_chat(scope, "user", question)
        store.add_chat(scope, "assistant", answer)
        return answer


# ----------------------------------------------------------------------------- report rendering
def render_report_md(incident_id: str, event: dict[str, Any], draft: DirectorReportDraft, consensus: ConsensusResult,
                     votes: list[AgentVote], malware: dict[str, Any], actions: list[ProposedAction],
                     campaign_id: str | None) -> str:
    """Deterministic Markdown: LLM prose is confined to its own sections, tables come from code."""
    L: list[str] = [f"# {draft.title}", f"**Incident** `{incident_id}` · **Severity** {draft.severity.upper()} · "
                    f"**Consensus** {consensus.verdict.value} · **Campaign** {campaign_id or 'none'}", "",
                    "## Executive summary", draft.executive_summary, "", "## Event",
                    f"- Host: `{event.get('host')}` · Source: `{event.get('source')}` · Src IP: `{event.get('src_ip')}` "
                    f"· User: `{event.get('user')}`", f"```\n{str(event.get('raw', ''))[:800]}\n```", "",
                    "## Specialist votes", "| Agent | Verdict | Confidence | Key indicators |", "|---|---|---|---|"]
    for v in votes:
        tag = "abstained" if v.abstained else v.verdict.value
        L.append(f"| {v.agent} | {tag} | {v.confidence:.2f} | {'; '.join(v.key_indicators[:3]).replace('|', '/')} |")
    L += ["", f"**Tally:** {consensus.rationale}"]
    if consensus.dissenters:
        L.append(f"**Dissent:** {', '.join(consensus.dissenters)}")
    L += ["", "## Reasoning by specialist"]
    L += [f"- **{v.agent}** ({v.model}): {v.reasoning}" for v in votes]
    moves = [m for v in votes for m in v.predicted_next_moves]
    if moves:
        L += ["", "## Predicted attacker next moves (Red Team)", *[f"1. {m}" for m in moves[:6]]]
    techniques = sorted({t for v in votes for t in v.mitre_techniques})
    if techniques:
        L += ["", f"**MITRE ATT&CK (model-asserted, verify):** {', '.join(techniques)}"]
    L += ["", "## Attack narrative", draft.attack_narrative]
    if draft.campaign_assessment:
        L += ["", "## Campaign assessment", draft.campaign_assessment]
    if malware and not malware.get("skipped"):
        L += ["", "## Malware analysis (static)", f"- Family guess: {malware.get('family_guess')} "
              f"({malware.get('confidence', 0):.2f})", f"- {malware.get('summary', '')}"]
    L += ["", "## Proposed actions (require CEO approval)"]
    if actions:
        for a in actions:
            L += [f"- `{a.action_id}` **{a.kind.value}** → `{a.target}`  \n  Rationale: {a.rationale}  \n"
                  f"  Risk if wrong: {a.risk_if_wrong or 'n/a'}  \n  Reversible: {a.reversible} · Preview: `{a.preview}`"]
    else:
        L.append("_No actions proposed._")
    if draft.open_questions:
        L += ["", "## Open questions", *[f"- {q}" for q in draft.open_questions]]
    return "\n".join(L)
