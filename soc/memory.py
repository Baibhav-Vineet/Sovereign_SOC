"""Long-term semantic memory (local Qdrant + local embeddings).

Complements the two other memory layers:

* LangGraph checkpointer (SQLite)  -> per-incident graph state, resumable after a crash.
* ``Store.entities`` (SQLite)      -> exact-match attacker memory (IPs, hashes, domains, campaigns).
* ``VectorMemory`` (this module)   -> fuzzy "have we seen something like this?" recall.

Every failure here is non-fatal: the SOC keeps working without semantic recall.
"""
from __future__ import annotations

import uuid
from typing import Any

from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

from .config import assert_local_endpoint
from .llm import LocalLLM
from .store import Store

_COLLECTION = "soc_incident_memory"


class VectorMemory:
    """Semantic recall over closed incidents."""

    def __init__(self, url: str, llm: LocalLLM, embed_model: str, store: Store) -> None:
        assert_local_endpoint(url, "Qdrant")
        self._client = QdrantClient(location=":memory:") if url == ":memory:" else QdrantClient(url=url, timeout=10)
        self._llm, self._model, self._store = llm, embed_model, store
        self._ready = False

    def _ensure(self, dim: int) -> None:
        if self._ready:
            return
        existing = {c.name for c in self._client.get_collections().collections}
        if _COLLECTION not in existing:
            self._client.create_collection(_COLLECTION, vectors_config=VectorParams(size=dim, distance=Distance.COSINE))
        self._ready = True

    def remember(self, incident_id: str, text: str, payload: dict[str, Any]) -> bool:
        """Embed and store an incident summary. Returns False on (logged) failure."""
        try:
            vec = self._llm.embed(self._model, [text[:6000]])[0]
            self._ensure(len(vec))
            self._client.upsert(_COLLECTION, points=[PointStruct(
                id=str(uuid.uuid5(uuid.NAMESPACE_URL, incident_id)), vector=vec,
                payload={"incident_id": incident_id, "text": text[:1500], **payload})])
            return True
        except Exception as exc:
            self._store.log("WARNING", "vector_memory", f"remember({incident_id}) failed", str(exc))
            return False

    def recall(self, text: str, k: int = 4, min_score: float = 0.55, exclude: str = "") -> list[dict[str, Any]]:
        """Return up to ``k`` similar past incidents (cosine >= ``min_score``)."""
        try:
            vec = self._llm.embed(self._model, [text[:6000]])[0]
            self._ensure(len(vec))
            hits = self._client.query_points(_COLLECTION, query=vec, limit=k + 1, with_payload=True).points
            return [
                {"incident_id": h.payload["incident_id"], "score": round(h.score, 3),
                 "verdict": h.payload.get("verdict"), "summary": h.payload.get("text", "")[:400]}
                for h in hits
                if h.payload and h.score >= min_score and h.payload.get("incident_id") != exclude
            ][:k]
        except Exception as exc:
            self._store.log("WARNING", "vector_memory", "recall failed", str(exc))
            return []

    def health(self) -> bool:
        try:
            self._client.get_collections()
            return True
        except Exception:
            return False
