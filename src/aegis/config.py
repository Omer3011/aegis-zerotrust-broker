"""Runtime configuration. Everything comes from environment variables (AEGIS_*), per the broker contract.

Nothing sandbox-specific is hard-coded here: agent lists, the resource catalogue and the policy are all
loaded from files whose paths are given by env vars.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AEGIS_", extra="ignore")

    # Network
    host: str = "0.0.0.0"
    port: int = 8080
    upstream_url: str = "http://localhost:9000/mcp"
    upstream_timeout_s: float = 20.0  # stays inside the 30 s per-call budget
    max_request_bytes: int = 1_000_000  # larger JSON-RPC bodies are rejected before parsing

    # Policy & catalogue
    policy_path: Path = Path("policies/acme.yaml")
    catalogue_path: Path | None = None
    policy_poll_interval_s: float = 0.5
    admin_token: str | None = None  # required for POST /admin/policy; None disables the endpoint
    dashboard_token: str | None = None  # if set, the SOC dashboard, /events and /admin/status need it (Basic or Bearer)

    # Identity
    identity_mode: str = "hmac-jwt"  # hmac-jwt | ed25519-jwt | static (adapter decides)
    identity_secret: str | None = None
    identity_public_key_path: Path | None = None
    token_max_age_s: int = 900
    token_leeway_s: int = 30
    identity_issuer: str | None = None  # when set, tokens must carry this `iss`
    identity_audience: str | None = None  # when set, tokens must carry this `aud`
    identity_single_use: bool = False  # when true, each `jti` is accepted once (replay protection)

    # Audit
    audit_path: Path = Path("audit/aegis-audit.jsonl")
    audit_signing_key_path: Path | None = None  # Ed25519 private key (PEM). Generated ephemeral if absent.
    audit_public_key_path: Path | None = None

    # Detection
    classifier_enabled: bool = False
    classifier_model_dir: Path = Path("models/pi-classifier")
    classifier_max_chunks: int = 4
    detector_timeout_s: float = 2.0
    shared_taint: bool = True  # hostile fingerprints shared across sessions (False: per session/run)
    # Spotlighting: frame untrusted output as data for the agent. off | suspicious (output the detectors flag but
    # did not redact) | untrusted (every untrusted output; each is then reported as monitored)
    spotlight: str = "suspicious"
    # Slow-drip budget: distinct sensitive values one agent may send to one outside destination per window, across
    # sessions and runs (0 disables). Only sends that executed count.
    drip_budget: int = 3
    drip_window_s: float = 86400.0
    # Evaluation only (ablation studies): comma-separated layers to switch off:
    # injection, provenance, business, taint, sanitize. Never set in production.
    ablate: str = ""

    # Step-up
    stepup_url: str | None = None
    stepup_timeout_s: float = 8.0
    stepup_max_per_min: int = 10  # per agent; beyond this step-ups are refused (approver-flooding guard)

    # Trust
    trust_initial: float = 0.8
    trust_recovery_per_clean_call: float = 0.01


@lru_cache
def get_settings() -> Settings:
    return Settings()
