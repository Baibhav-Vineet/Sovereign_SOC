"""The agency's always-on process: ingest -> investigate -> apply CEO decisions.

Three cooperating threads (privilege-separated from the dashboard, which never
touches the graph or the executor):

* ingest       tails logs, scores lines, queues incidents in SQLite
* investigate  claims queued incidents and drives the graph until it finishes or hits the HITL gate
* decisions    resumes graphs whose CEO decision has been written (signed) by the dashboard
* health       heartbeat + Ollama/Qdrant probes for the dashboard

Run:  python -m soc.daemon --tail /var/log/auth.log
      python -m soc.daemon --replay samples/events.jsonl
"""
from __future__ import annotations

import argparse
import json
import logging
import signal
import threading
import time
from pathlib import Path

from langgraph.types import Command

from .graph import Runtime, build_runtime
from .ingest import LogTailer, Scorer, replay_file

log = logging.getLogger("soc.daemon")


class AgencyDaemon:
    """Owns the worker threads and the shutdown event."""

    def __init__(self, rt: Runtime, tails: list[Path], replays: list[Path]) -> None:
        self.rt, self.tails, self.replays = rt, tails, replays
        self.stop = threading.Event()

    # ------------------------------------------------------------------ ingest
    def _ingest_loop(self) -> None:
        s, store = self.rt.settings, self.rt.store
        scorer, tailers = Scorer(), [LogTailer(p, store) for p in self.tails]
        for path in self.replays:  # one-shot replay bypasses the threshold: operator asked for it
            for ev in replay_file(path):
                store.create_incident(ev.model_dump(mode="json"))
            store.log("INFO", "ingest", f"replayed {path}")
        while not self.stop.is_set():
            try:
                for t in tailers:
                    for line in t.poll():
                        ev = scorer.score(line)
                        if ev and scorer.should_emit(ev, s.escalation_threshold):
                            iid = store.create_incident(ev.model_dump(mode="json"))
                            store.log("INFO", "ingest", f"queued {iid} score={ev.heuristic_score} {ev.heuristic_tags}")
            except Exception as exc:
                store.log("ERROR", "ingest", f"{type(exc).__name__}: {exc}")
            self.stop.wait(s.poll_interval_s)

    # ------------------------------------------------------------------ investigate
    def _investigate_loop(self) -> None:
        store, graph = self.rt.store, self.rt.graph
        while not self.stop.is_set():
            job = store.claim_next_queued()
            if not job:
                self.stop.wait(self.rt.settings.poll_interval_s)
                continue
            iid = job["incident_id"]
            try:
                graph.invoke({"incident_id": iid, "event": json.loads(job["event_json"]), "votes": [], "errors": []},
                             {"configurable": {"thread_id": iid}})
            except Exception as exc:
                store.log("CRITICAL", "graph", f"{iid} crashed: {type(exc).__name__}: {exc}")
                store.update_incident(iid, status="error", error=str(exc)[:500])

    # ------------------------------------------------------------------ decisions
    def _decision_loop(self) -> None:
        store, graph = self.rt.store, self.rt.graph
        while not self.stop.is_set():
            for d in store.pending_decisions():
                iid, cfg = d["incident_id"], {"configurable": {"thread_id": d["incident_id"]}}
                try:
                    snap = graph.get_state(cfg)
                    if "hitl_gate" not in snap.next:
                        store.log("WARNING", "decisions", f"{iid}: no pending approval; decision ignored")
                    else:
                        payload = {**json.loads(d["decision_json"]), "signature": d["signature"]}
                        graph.invoke(Command(resume=payload), cfg)
                except Exception as exc:
                    store.log("CRITICAL", "decisions", f"{iid}: resume failed: {type(exc).__name__}: {exc}")
                    store.update_incident(iid, status="error", error=str(exc)[:500])
                store.mark_decision_applied(d["id"])
            self.stop.wait(1.0)

    # ------------------------------------------------------------------ health
    def _health_loop(self) -> None:
        s, store = self.rt.settings, self.rt.store
        required = [s.model_director, s.model_specialist, s.model_embed]
        while not self.stop.is_set():
            store.kv_set("health", {
                "ollama": self.rt.llm.health(required), "qdrant": self.rt.memory.health(),
                "feed_indicators": self.rt.feed.size, "execution_mode": s.execution_mode,
                "queue": store.count_by_status()})
            self.stop.wait(15)

    # ------------------------------------------------------------------ lifecycle
    def run(self) -> None:
        threads = [threading.Thread(target=t, name=t.__name__, daemon=True)
                   for t in (self._ingest_loop, self._investigate_loop, self._decision_loop, self._health_loop)]
        for t in threads:
            t.start()
        self.rt.store.log("INFO", "daemon", f"agency online (execution_mode={self.rt.settings.execution_mode})")
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGTERM, lambda *_: self.stop.set())
        try:
            while not self.stop.is_set():
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.stop.set()
        self.rt.store.log("INFO", "daemon", "agency offline")


def main() -> None:
    ap = argparse.ArgumentParser(description="Sovereign AI SOC daemon")
    ap.add_argument("--tail", action="append", default=[], type=Path, help="log file to follow (repeatable)")
    ap.add_argument("--replay", action="append", default=[], type=Path, help="JSONL events to queue once")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    AgencyDaemon(build_runtime(), args.tail, args.replay).run()


if __name__ == "__main__":
    main()
