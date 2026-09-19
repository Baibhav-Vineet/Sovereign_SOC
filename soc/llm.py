"""Thin, hardened client for the local Ollama daemon.

* Structured output: the pydantic JSON-schema is passed as Ollama's ``format`` so
  the model is grammar-constrained, then re-validated. Invalid output triggers a
  bounded self-repair loop; after that the call raises ``LLMError`` and the caller
  abstains (fail-closed for execution, fail-open for analysis).
* Sovereignty guard: the endpoint is verified local at construction time.
"""
from __future__ import annotations

import time
from typing import Any, TypeVar

import httpx
import ollama
from pydantic import BaseModel, ValidationError

from .config import assert_local_endpoint

T = TypeVar("T", bound=BaseModel)


class LLMError(RuntimeError):
    """Raised when the local model cannot produce a valid answer."""


class LocalLLM:
    """Wrapper around ``ollama.Client`` with retries and schema validation."""

    def __init__(self, host: str, timeout_s: float = 180.0, retries: int = 2) -> None:
        assert_local_endpoint(host, "Ollama")
        self._client = ollama.Client(host=host, timeout=timeout_s)
        self.retries = retries

    # ------------------------------------------------------------------ chat
    def structured(self, *, model: str, system: str, user: str, schema: type[T],
                   temperature: float = 0.1, num_ctx: int = 8192) -> T:
        """Return a validated ``schema`` instance produced by ``model``."""
        messages: list[dict[str, str]] = [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ]
        last_err: Exception | None = None
        for attempt in range(self.retries + 1):
            content = ""
            try:
                resp = self._client.chat(
                    model=model, messages=messages, format=schema.model_json_schema(),
                    options={"temperature": temperature, "num_ctx": num_ctx},
                )
                content = resp["message"]["content"]
                return schema.model_validate_json(content)
            except (ValidationError, ValueError) as exc:
                last_err = exc
                messages = messages + [
                    {"role": "assistant", "content": content[:4000]},
                    {"role": "user", "content": "Your previous output failed validation: "
                     f"{str(exc)[:400]}. Return ONLY a JSON object that satisfies the schema."},
                ]
            except (ollama.ResponseError, httpx.HTTPError, ConnectionError, TimeoutError) as exc:
                last_err = exc
                time.sleep(min(2 ** attempt, 8))
        raise LLMError(f"{model}: {type(last_err).__name__}: {last_err}")

    def text(self, *, model: str, system: str, messages: list[dict[str, str]],
             temperature: float = 0.3, num_ctx: int = 8192) -> str:
        """Free-text chat (used only for the CEO <-> Director conversation)."""
        try:
            resp = self._client.chat(
                model=model, messages=[{"role": "system", "content": system}, *messages],
                options={"temperature": temperature, "num_ctx": num_ctx},
            )
            return str(resp["message"]["content"])
        except (ollama.ResponseError, httpx.HTTPError, ConnectionError, TimeoutError) as exc:
            raise LLMError(f"{model}: {exc}") from exc

    def embed(self, model: str, texts: list[str]) -> list[list[float]]:
        """Embed ``texts`` with a local embedding model."""
        try:
            return [list(v) for v in self._client.embed(model=model, input=texts)["embeddings"]]
        except (ollama.ResponseError, httpx.HTTPError, ConnectionError, TimeoutError) as exc:
            raise LLMError(f"embed {model}: {exc}") from exc

    # ------------------------------------------------------------------ health
    def health(self, required: list[str]) -> dict[str, Any]:
        """Report daemon reachability and which required models are pulled."""
        try:
            listing = self._client.list()
            names: set[str] = set()
            for m in listing["models"]:
                names.add(str(m["model"]))
            missing = [r for r in required if not any(n == r or n.split(":")[0] == r for n in names)]
            return {"up": True, "models": sorted(names), "missing": missing}
        except Exception as exc:  # health checks must never raise
            return {"up": False, "error": str(exc)[:200], "models": [], "missing": required}
