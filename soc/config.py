"""Runtime configuration for the Sovereign AI SOC.

Everything is environment-driven (a ``.env`` file in the working directory is
honoured). The module also enforces the *sovereignty* invariant: every model or
vector-DB endpoint must resolve to loopback / private address space, so a
mis-typed ``OLLAMA_HOST`` can never ship log data to a third party.
"""
from __future__ import annotations

import ipaddress
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

try:  # optional convenience
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

_LOCAL_HOSTNAMES = {"localhost", "ollama", "qdrant", "host.docker.internal"}


class SovereigntyViolation(RuntimeError):
    """Raised when a configured endpoint is not local / private."""


def assert_local_endpoint(url: str, label: str) -> str:
    """Return ``url`` if it points at a local/private host, else raise.

    ``":memory:"`` is accepted for the embedded vector store used in tests.
    """
    if url == ":memory:":
        return url
    host = urlparse(url if "://" in url else f"http://{url}").hostname or ""
    if host in _LOCAL_HOSTNAMES:
        return url
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise SovereigntyViolation(
            f"{label} endpoint '{url}' is a public hostname; refusing to start."
        ) from exc
    if ip.is_loopback or ip.is_private:
        return url
    raise SovereigntyViolation(f"{label} endpoint '{url}' is a public IP; refusing to start.")


def _csv(name: str, default: str) -> frozenset[str]:
    return frozenset(x.strip() for x in os.environ.get(name, default).split(",") if x.strip())


@dataclass(frozen=True)
class Settings:
    """Immutable settings snapshot."""

    data_dir: Path
    ollama_host: str
    model_director: str
    model_specialist: str
    model_embed: str
    qdrant_url: str
    llm_timeout_s: float
    llm_retries: int
    escalation_threshold: int
    execution_mode: str  # "dry_run" (default) | "live"
    privilege_prefix: tuple[str, ...]
    protected_ips: frozenset[str]
    protected_accounts: frozenset[str]
    ceo_passphrase: str
    poll_interval_s: float

    # ---- derived paths -------------------------------------------------
    @property
    def db_path(self) -> Path:
        return self.data_dir / "soc.sqlite"

    @property
    def checkpoint_path(self) -> Path:
        return self.data_dir / "checkpoints.sqlite"

    @property
    def feeds_dir(self) -> Path:
        return Path(os.environ.get("SOC_FEEDS_DIR", "data/threat_feeds"))

    @property
    def evidence_dir(self) -> Path:
        return Path(os.environ.get("SOC_EVIDENCE_DIR", "data/evidence"))

    @property
    def quarantine_dir(self) -> Path:
        return self.data_dir / "quarantine"

    @property
    def key_path(self) -> Path:
        return self.data_dir / ".approval_key"

    # ---- construction --------------------------------------------------
    @classmethod
    def from_env(cls) -> "Settings":
        """Build settings from environment variables and validate them."""
        env = os.environ.get
        mode = env("SOC_EXECUTION_MODE", "dry_run").lower()
        if mode not in {"dry_run", "live"}:
            raise ValueError("SOC_EXECUTION_MODE must be 'dry_run' or 'live'")
        prefix = tuple(env("SOC_PRIVILEGE_PREFIX", "sudo -n").split())
        settings = cls(
            data_dir=Path(env("SOC_DATA_DIR", "var")),
            ollama_host=assert_local_endpoint(env("OLLAMA_HOST_URL", "http://127.0.0.1:11434"), "Ollama"),
            model_director=env("SOC_MODEL_DIRECTOR", "qwen2.5:14b"),
            model_specialist=env("SOC_MODEL_SPECIALIST", "llama3.1:8b"),
            model_embed=env("SOC_MODEL_EMBED", "nomic-embed-text"),
            qdrant_url=assert_local_endpoint(env("QDRANT_URL", "http://127.0.0.1:6333"), "Qdrant"),
            llm_timeout_s=float(env("SOC_LLM_TIMEOUT", "180")),
            llm_retries=int(env("SOC_LLM_RETRIES", "2")),
            escalation_threshold=int(env("SOC_ESCALATION_THRESHOLD", "40")),
            execution_mode=mode,
            privilege_prefix=prefix,
            protected_ips=_csv("SOC_PROTECTED_IPS", "127.0.0.1,::1,0.0.0.0"),
            protected_accounts=_csv("SOC_PROTECTED_ACCOUNTS", "root,daemon,bin,sys,ubuntu"),
            ceo_passphrase=env("SOC_CEO_PASSPHRASE", ""),
            poll_interval_s=float(env("SOC_POLL_INTERVAL", "2")),
        )
        settings.ensure_dirs()
        return settings

    def ensure_dirs(self) -> None:
        """Create writable directories with restrictive permissions."""
        for d in (self.data_dir, self.quarantine_dir, self.evidence_dir, self.feeds_dir):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(self.data_dir, 0o700)
        os.chmod(self.quarantine_dir, 0o700)

    def approval_key(self) -> bytes:
        """Secret used to HMAC-sign CEO approvals (env var or 0600 key file)."""
        env_key = os.environ.get("SOC_APPROVAL_KEY")
        if env_key:
            return env_key.encode()
        if not self.key_path.exists():
            self.key_path.write_text(secrets.token_hex(32))
            os.chmod(self.key_path, 0o600)
        return self.key_path.read_text().strip().encode()
