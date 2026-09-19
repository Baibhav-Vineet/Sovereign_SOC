"""Graph assembly and runtime factory.

Topology::

    START -> dispatch --+--> soc ------+
                        +--> threat ---+
                        +--> dfir -----+--> tally --(SAFE & quorum)--------------> close -> END
                        +--> hacker ---+      |
                        +--> malware --+      +--(else)--> report -> hitl_gate --(approved)--> execute -> close
                                                                         |
                                                                         +--(none approved)--------------> close

The four voters run as one LangGraph super-step (true fan-out); the join edge waits
for all five branches before ``tally`` fires.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph

from .agents import (AgentDeps, DFIRAgent, MalwareAnalystAgent, RedTeamAgent, SOCAnalystAgent, ThreatIntelAgent)
from .config import Settings
from .director import Director
from .llm import LocalLLM
from .memory import VectorMemory
from .state import SOCState
from .store import Store
from .tools import ThreatFeed


def build_graph(deps: AgentDeps, checkpointer: SqliteSaver):
    """Compile the investigation graph with a durable checkpointer."""
    director = Director(deps)
    specialists = {
        "soc": SOCAnalystAgent(deps), "threat": ThreatIntelAgent(deps), "dfir": DFIRAgent(deps),
        "hacker": RedTeamAgent(deps), "malware": MalwareAnalystAgent(deps),
    }
    for member in (director, *specialists.values()):
        member.announce()
    g = StateGraph(SOCState)
    g.add_node("dispatch", director.dispatch)
    for key, agent in specialists.items():
        g.add_node(key, agent.run)
    g.add_node("tally", director.tally)
    g.add_node("report", director.write_report)
    g.add_node("hitl_gate", director.hitl_gate)
    g.add_node("execute", director.execute)
    g.add_node("close", director.close)

    g.add_edge(START, "dispatch")
    for key in specialists:
        g.add_edge("dispatch", key)          # parallel fan-out
    g.add_edge(list(specialists), "tally")   # fan-in barrier
    g.add_conditional_edges("tally", director.route_after_tally, {"report": "report", "close": "close"})
    g.add_edge("report", "hitl_gate")
    g.add_conditional_edges("hitl_gate", director.route_after_gate, {"execute": "execute", "close": "close"})
    g.add_edge("execute", "close")
    g.add_edge("close", END)
    return g.compile(checkpointer=checkpointer)


@dataclass
class Runtime:
    """Bundle of long-lived services. The dashboard builds it with ``with_graph=False``."""

    settings: Settings
    store: Store
    llm: LocalLLM
    memory: VectorMemory
    feed: ThreatFeed
    deps: AgentDeps
    graph: object | None = None


def build_runtime(settings: Settings | None = None, with_graph: bool = True, llm: LocalLLM | None = None) -> Runtime:
    """Wire settings -> store -> LLM -> memory -> (optionally) the compiled graph.

    ``llm`` lets tests inject a fake model; production always uses the local Ollama client.
    """
    s = settings or Settings.from_env()
    store = Store(s.db_path)
    llm = llm or LocalLLM(s.ollama_host, s.llm_timeout_s, s.llm_retries)
    memory = VectorMemory(s.qdrant_url, llm, s.model_embed, store)
    feed = ThreatFeed(s.feeds_dir)
    deps = AgentDeps(settings=s, llm=llm, store=store, memory=memory, feed=feed)
    graph = None
    if with_graph:
        conn = sqlite3.connect(s.checkpoint_path, check_same_thread=False, timeout=30)
        conn.execute("PRAGMA journal_mode=WAL")
        graph = build_graph(deps, SqliteSaver(conn))
    return Runtime(s, store, llm, memory, feed, deps, graph)
