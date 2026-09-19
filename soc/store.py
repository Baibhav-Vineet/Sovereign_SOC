"""Operational store (SQLite / WAL) shared by the daemon and the dashboard.

Holds everything the CEO console needs to render without touching the LangGraph
checkpointer: incident queue, agent status board, system log, signed decisions,
audit trail, entity (attacker) memory, campaign links and chat history.

The daemon is the *only* writer of incident state; the dashboard writes exactly
two things: signed decisions and new queued test events.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any, Iterable

from .schemas import VERDICT_RANK, Verdict, utcnow

_SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents(
  incident_id TEXT PRIMARY KEY, created_at TEXT, updated_at TEXT, status TEXT,
  severity TEXT, verdict TEXT, title TEXT, host TEXT, src_ip TEXT,
  heuristic_score INTEGER, campaign_id TEXT, event_json TEXT, consensus_json TEXT,
  report_md TEXT, error TEXT);
CREATE INDEX IF NOT EXISTS ix_inc_status ON incidents(status, created_at);
CREATE TABLE IF NOT EXISTS agent_status(
  agent TEXT PRIMARY KEY, title TEXT, state TEXT, task TEXT, incident_id TEXT,
  updated_at TEXT, last_error TEXT);
CREATE TABLE IF NOT EXISTS system_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, level TEXT, component TEXT,
  message TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS decisions(
  id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT, decision_json TEXT,
  signature TEXT, created_at TEXT, applied_at TEXT);
CREATE TABLE IF NOT EXISTS staged_actions(
  action_id TEXT PRIMARY KEY, incident_id TEXT, kind TEXT, target TEXT,
  action_json TEXT, status TEXT, result_json TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, incident_id TEXT, actor TEXT,
  event TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS entities(
  kind TEXT, value TEXT, first_seen TEXT, last_seen TEXT, hits INTEGER,
  max_verdict TEXT, campaign_id TEXT, PRIMARY KEY(kind, value));
CREATE TABLE IF NOT EXISTS incident_entities(
  incident_id TEXT, kind TEXT, value TEXT, PRIMARY KEY(incident_id, kind, value));
CREATE TABLE IF NOT EXISTS chat(
  id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT, role TEXT, content TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS ingest_offsets(path TEXT PRIMARY KEY, inode INTEGER, offset INTEGER);
"""


class Store:
    """Thread-safe wrapper around one SQLite connection (one per process)."""

    def __init__(self, path: Path) -> None:
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False, timeout=30, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        for pragma in ("journal_mode=WAL", "synchronous=NORMAL", "busy_timeout=30000"):
            self._conn.execute(f"PRAGMA {pragma}")
        self._conn.executescript(_SCHEMA)

    # ------------------------------------------------------------------ helpers
    def _q(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, tuple(params)).fetchall()

    @staticmethod
    def _dicts(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ incidents
    def create_incident(self, event: dict[str, Any], status: str = "queued") -> str:
        """Insert a new incident row and return its id."""
        incident_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
        now = utcnow().isoformat()
        self._q(
            "INSERT INTO incidents(incident_id, created_at, updated_at, status, host, src_ip,"
            " heuristic_score, event_json, title) VALUES (?,?,?,?,?,?,?,?,?)",
            (incident_id, now, now, status, event.get("host"), event.get("src_ip"),
             event.get("heuristic_score", 0), json.dumps(event, default=str),
             (event.get("raw") or "")[:90]),
        )
        return incident_id

    def claim_next_queued(self) -> dict[str, Any] | None:
        """Atomically move the oldest queued incident to 'investigating' and return it."""
        rows = self._q(
            "UPDATE incidents SET status='investigating', updated_at=? WHERE incident_id="
            "(SELECT incident_id FROM incidents WHERE status='queued' ORDER BY created_at LIMIT 1)"
            " RETURNING incident_id, event_json",
            (utcnow().isoformat(),),
        )
        return dict(rows[0]) if rows else None

    def update_incident(self, incident_id: str, **fields: Any) -> None:
        """Update arbitrary incident columns (dict/list values are JSON-encoded)."""
        if not fields:
            return
        fields["updated_at"] = utcnow().isoformat()
        cols = ", ".join(f"{k}=?" for k in fields)
        vals = [json.dumps(v, default=str) if isinstance(v, (dict, list)) else v for v in fields.values()]
        self._q(f"UPDATE incidents SET {cols} WHERE incident_id=?", (*vals, incident_id))

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        rows = self._q("SELECT * FROM incidents WHERE incident_id=?", (incident_id,))
        return dict(rows[0]) if rows else None

    def list_incidents(self, statuses: list[str] | None = None, limit: int = 200) -> list[dict[str, Any]]:
        if statuses:
            marks = ",".join("?" * len(statuses))
            rows = self._q(
                f"SELECT * FROM incidents WHERE status IN ({marks}) ORDER BY created_at DESC LIMIT ?",
                (*statuses, limit),
            )
        else:
            rows = self._q("SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?", (limit,))
        return self._dicts(rows)

    def count_by_status(self) -> dict[str, int]:
        return {r["status"]: r["n"] for r in self._q("SELECT status, COUNT(*) n FROM incidents GROUP BY status")}

    # ------------------------------------------------------------------ agent board / logs
    def set_agent_status(self, agent: str, state: str, task: str = "", incident_id: str = "",
                         title: str = "", last_error: str = "") -> None:
        self._q(
            "INSERT INTO agent_status(agent,title,state,task,incident_id,updated_at,last_error)"
            " VALUES (?,?,?,?,?,?,?) ON CONFLICT(agent) DO UPDATE SET "
            "title=CASE WHEN excluded.title<>'' THEN excluded.title ELSE title END,"
            "state=excluded.state, task=excluded.task, incident_id=excluded.incident_id,"
            "updated_at=excluded.updated_at,"
            "last_error=CASE WHEN excluded.last_error<>'' THEN excluded.last_error ELSE last_error END",
            (agent, title, state, task, incident_id, utcnow().isoformat(), last_error),
        )

    def list_agent_status(self) -> list[dict[str, Any]]:
        return self._dicts(self._q("SELECT * FROM agent_status ORDER BY agent"))

    def log(self, level: str, component: str, message: str, detail: str = "") -> None:
        self._q("INSERT INTO system_log(ts,level,component,message,detail) VALUES (?,?,?,?,?)",
                (utcnow().isoformat(), level.upper(), component, message[:2000], detail[:4000]))

    def recent_logs(self, limit: int = 200, min_level: str | None = None) -> list[dict[str, Any]]:
        if min_level == "ERROR":
            rows = self._q("SELECT * FROM system_log WHERE level IN ('ERROR','CRITICAL') "
                           "ORDER BY id DESC LIMIT ?", (limit,))
        elif min_level == "WARNING":
            rows = self._q("SELECT * FROM system_log WHERE level IN ('WARNING','ERROR','CRITICAL') "
                           "ORDER BY id DESC LIMIT ?", (limit,))
        else:
            rows = self._q("SELECT * FROM system_log ORDER BY id DESC LIMIT ?", (limit,))
        return self._dicts(rows)

    def audit(self, incident_id: str, actor: str, event: str, detail: str = "") -> None:
        self._q("INSERT INTO audit_log(ts,incident_id,actor,event,detail) VALUES (?,?,?,?,?)",
                (utcnow().isoformat(), incident_id, actor, event, detail[:4000]))

    def list_audit(self, incident_id: str) -> list[dict[str, Any]]:
        return self._dicts(self._q("SELECT * FROM audit_log WHERE incident_id=? ORDER BY id", (incident_id,)))

    def kv_set(self, key: str, value: Any) -> None:
        self._q("INSERT INTO kv(key,value,updated_at) VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET "
                "value=excluded.value, updated_at=excluded.updated_at",
                (key, json.dumps(value, default=str), utcnow().isoformat()))

    def kv_get(self, key: str) -> tuple[Any, str] | None:
        rows = self._q("SELECT value, updated_at FROM kv WHERE key=?", (key,))
        return (json.loads(rows[0]["value"]), rows[0]["updated_at"]) if rows else None

    # ------------------------------------------------------------------ decisions & actions
    def add_decision(self, incident_id: str, decision: dict[str, Any], signature: str) -> None:
        self._q("INSERT INTO decisions(incident_id,decision_json,signature,created_at) VALUES (?,?,?,?)",
                (incident_id, json.dumps(decision), signature, utcnow().isoformat()))

    def pending_decisions(self) -> list[dict[str, Any]]:
        return self._dicts(self._q("SELECT * FROM decisions WHERE applied_at IS NULL ORDER BY id"))

    def mark_decision_applied(self, decision_id: int) -> None:
        self._q("UPDATE decisions SET applied_at=? WHERE id=?", (utcnow().isoformat(), decision_id))

    def stage_action(self, action: dict[str, Any]) -> None:
        self._q("INSERT OR REPLACE INTO staged_actions(action_id,incident_id,kind,target,action_json,"
                "status,updated_at) VALUES (?,?,?,?,?,'pending',?)",
                (action["action_id"], action["incident_id"], action["kind"], action["target"],
                 json.dumps(action, default=str), utcnow().isoformat()))

    def get_action(self, action_id: str) -> dict[str, Any] | None:
        rows = self._q("SELECT * FROM staged_actions WHERE action_id=?", (action_id,))
        return dict(rows[0]) if rows else None

    def set_action_status(self, action_id: str, status: str, result: dict[str, Any] | None = None) -> None:
        self._q("UPDATE staged_actions SET status=?, result_json=?, updated_at=? WHERE action_id=?",
                (status, json.dumps(result, default=str) if result else None,
                 utcnow().isoformat(), action_id))

    def list_actions(self, incident_id: str) -> list[dict[str, Any]]:
        return self._dicts(self._q("SELECT * FROM staged_actions WHERE incident_id=?", (incident_id,)))

    # ------------------------------------------------------------------ entity / campaign memory
    def record_entities(self, incident_id: str, entities: list[tuple[str, str]], verdict: Verdict) -> str | None:
        """Upsert attacker-side entities and return the (possibly merged) campaign id.

        Entities sharing an incident are unified under one campaign; a campaign is
        only minted for non-SAFE verdicts.
        """
        now = utcnow().isoformat()
        with self._lock:
            campaign: str | None = None
            for kind, value in entities:
                row = self._q("SELECT campaign_id FROM entities WHERE kind=? AND value=?", (kind, value))
                if row and row[0]["campaign_id"]:
                    campaign = row[0]["campaign_id"]
                    break
            if campaign is None and verdict != Verdict.SAFE and entities:
                campaign = f"CMP-{uuid.uuid4().hex[:8].upper()}"
            for kind, value in entities:
                row = self._q("SELECT max_verdict FROM entities WHERE kind=? AND value=?", (kind, value))
                prev = Verdict(row[0]["max_verdict"]) if row else Verdict.SAFE
                best = verdict if VERDICT_RANK[verdict] > VERDICT_RANK[prev] else prev
                self._q(
                    "INSERT INTO entities(kind,value,first_seen,last_seen,hits,max_verdict,campaign_id)"
                    " VALUES (?,?,?,?,1,?,?) ON CONFLICT(kind,value) DO UPDATE SET last_seen=?,"
                    " hits=hits+1, max_verdict=?, campaign_id=COALESCE(?, campaign_id)",
                    (kind, value, now, now, best.value, campaign, now, best.value, campaign),
                )
                self._q("INSERT OR IGNORE INTO incident_entities VALUES (?,?,?)", (incident_id, kind, value))
            return campaign

    def entity_history(self, kind: str, value: str) -> dict[str, Any] | None:
        rows = self._q("SELECT * FROM entities WHERE kind=? AND value=?", (kind, value))
        return dict(rows[0]) if rows else None

    def related_incidents(self, entities: list[tuple[str, str]], exclude: str, limit: int = 5) -> list[dict[str, Any]]:
        """Previous incidents that share at least one entity with the current one."""
        if not entities:
            return []
        clauses = " OR ".join("(ie.kind=? AND ie.value=?)" for _ in entities)
        params: list[Any] = [x for pair in entities for x in pair]
        rows = self._q(
            "SELECT DISTINCT i.incident_id, i.created_at, i.verdict, i.title, i.campaign_id, i.status "
            "FROM incidents i JOIN incident_entities ie ON ie.incident_id=i.incident_id "
            f"WHERE ({clauses}) AND i.incident_id<>? ORDER BY i.created_at DESC LIMIT ?",
            (*params, exclude, limit),
        )
        return self._dicts(rows)

    def list_campaigns(self) -> list[dict[str, Any]]:
        return self._dicts(self._q(
            "SELECT campaign_id, COUNT(*) AS entities, SUM(hits) AS hits, MIN(first_seen) AS first_seen,"
            " MAX(last_seen) AS last_seen FROM entities WHERE campaign_id IS NOT NULL "
            "GROUP BY campaign_id ORDER BY last_seen DESC"))

    # ------------------------------------------------------------------ chat memory
    def add_chat(self, scope: str, role: str, content: str) -> None:
        self._q("INSERT INTO chat(scope,role,content,ts) VALUES (?,?,?,?)",
                (scope, role, content, utcnow().isoformat()))

    def chat_history(self, scope: str, limit: int = 12) -> list[dict[str, Any]]:
        rows = self._q("SELECT role, content, ts FROM chat WHERE scope=? ORDER BY id DESC LIMIT ?", (scope, limit))
        return list(reversed(self._dicts(rows)))

    # ------------------------------------------------------------------ ingest offsets
    def get_offset(self, path: str) -> tuple[int, int] | None:
        rows = self._q("SELECT inode, offset FROM ingest_offsets WHERE path=?", (path,))
        return (rows[0]["inode"], rows[0]["offset"]) if rows else None

    def set_offset(self, path: str, inode: int, offset: int) -> None:
        self._q("INSERT OR REPLACE INTO ingest_offsets VALUES (?,?,?)", (path, inode, offset))
