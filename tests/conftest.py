import time
import uuid
from pathlib import Path

import jwt
import pytest

from aegis.broker import Broker, CallContext
from aegis.config import Settings
from aegis.devtools import mock_upstream

ROOT = Path(__file__).resolve().parents[1]
SECRET = "test-secret-please-change-0123456789"


def mint(agent: str, sid: str = "s1", ttl: int = 600, secret: str = SECRET, **extra) -> str:
    now = int(time.time())
    return jwt.encode({"sub": agent, "sid": sid, "iat": now, "exp": now + ttl, "jti": uuid.uuid4().hex, **extra},
                      secret, algorithm="HS256")


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    pol = tmp_path / "policy.yaml"
    pol.write_text((ROOT / "policies" / "example.yaml").read_text())
    return Settings(policy_path=pol, audit_path=tmp_path / "audit.jsonl", identity_secret=SECRET,
                    audit_public_key_path=tmp_path / "audit-public.pem", admin_token="admin-test-token")


@pytest.fixture
def broker(settings: Settings) -> Broker:
    return Broker(settings)


class Mock:
    """In-process stand-in for the upstream: calls the mock tool functions directly."""

    def __init__(self):
        self.server = mock_upstream.build()
        self.calls: list[tuple[str, dict]] = []

    async def __call__(self, tool: str, args: dict) -> dict:
        import json

        self.calls.append((tool, args))
        fn = self.server._tool_manager.get_tool(tool).fn
        out = fn(**args)
        text = out if isinstance(out, str) else json.dumps(out)
        return {"content": [{"type": "text", "text": text}], "isError": False}


@pytest.fixture
def upstream() -> Mock:
    return Mock()


@pytest.fixture
def call(broker: Broker, upstream: Mock):
    async def _call(agent: str, tool: str, args: dict, token: str | None = "auto", sid: str = "s1", claimed: str | None = None):
        tok = mint(agent, sid) if token == "auto" else token
        return await broker.handle_call(CallContext(tool, args, tok, claimed), upstream)

    return _call
