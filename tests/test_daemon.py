"""Daemon integration: replay -> investigate -> dashboard-style signed decision -> resume."""
import json
import threading
import time
from pathlib import Path

from soc.actions import sign_approval
from soc.daemon import AgencyDaemon
from soc.graph import Runtime

ROOT = Path(__file__).resolve().parents[1]


def wait_for(pred, timeout: float = 20.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.1)
    return False


def test_replay_then_ceo_decision_via_daemon(rt: Runtime):
    d = AgencyDaemon(rt, tails=[], replays=[ROOT / "samples/events.jsonl"])
    t = threading.Thread(target=d.run, daemon=True)
    t.start()
    try:
        assert wait_for(lambda: len(rt.store.list_incidents(["awaiting_ceo"])) == 3)
        inc = rt.store.list_incidents(["awaiting_ceo"])[0]        # fake model flags everything malicious
        actions = [a for a in rt.store.list_actions(inc["incident_id"]) if a["kind"] == "block_ip"]
        ids = [actions[0]["action_id"]]
        # exactly what the dashboard does: signed decision row, no graph access
        rt.store.add_decision(inc["incident_id"], {"approved_action_ids": ids, "note": "ok"},
                              sign_approval(rt.settings.approval_key(), inc["incident_id"], ids))
        assert wait_for(lambda: rt.store.get_incident(inc["incident_id"])["status"] == "closed_executed")
        assert wait_for(lambda: rt.store.kv_get("health") is not None)
        assert {a["agent"] for a in rt.store.list_agent_status()} >= {"Director", "SOC Analyst", "Red Team"}
    finally:
        d.stop.set()
        t.join(timeout=5)
