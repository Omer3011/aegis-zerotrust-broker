"""Stand-alone Sentinel broker: the vendored broker kit with Aegis's hooks, plus the SOC dashboard / admin plane.

    aegis sentinel

Configuration (environment only, per the broker contract section 8):

| Variable | Default | |
|---|---|---|
| SENTINEL_BROKER_TOKEN | contents of ``$SENTINEL_BROKER_TOKEN_FILE`` or ``.sentinel/broker.token`` | broker credential |
| SENTINEL_UPSTREAM_URL | http://127.0.0.1:8100/mcp | tool server |
| SENTINEL_APPROVER_URL | http://127.0.0.1:8102/approve | step-up approver |
| SENTINEL_CATALOG_DIR | sandbox package / ./catalog | agents.yaml, resources.yaml, tools.yaml |
| SENTINEL_BROKER_HOST / _PORT | 127.0.0.1 / 8200 | MCP listener (0.0.0.0 in the container) |
| AEGIS_DASHBOARD_PORT | 8300 (0 disables) | SOC dashboard + admin API, on its own port, never on the MCP path |
| AEGIS_* | see config.py | policy path, audit path and keys, admin token, ... |
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

import uvicorn


def _broker_token() -> str:
    tok = os.environ.get("SENTINEL_BROKER_TOKEN")
    if tok:
        return tok.strip()
    path = Path(os.environ.get("SENTINEL_BROKER_TOKEN_FILE", ".sentinel/broker.token"))
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    raise SystemExit("SENTINEL_BROKER_TOKEN (or SENTINEL_BROKER_TOKEN_FILE) is required")


def _dashboard_app(engine: Any, loop: asyncio.AbstractEventLoop):
    from fastapi import FastAPI

    from ..app import _offer, add_control_plane

    listeners: set[asyncio.Queue] = set()

    def push(rec: dict[str, Any]) -> None:
        for q in list(listeners):
            loop.call_soon_threadsafe(_offer, q, rec)

    engine.broker.audit.subscribe(push)
    engine.broker.events.subscribe(push)
    app = FastAPI(title="Aegis SOC dashboard")
    add_control_plane(app, lambda: engine.broker, engine.s, listeners)
    return app


async def serve() -> None:
    from . import hooks
    from .kit import build_broker

    engine = hooks.engine()  # load policy, catalogue and audit keys before accepting calls
    upstream = os.environ.get("SENTINEL_UPSTREAM_URL", "http://127.0.0.1:8100/mcp")
    approver = os.environ.get("SENTINEL_APPROVER_URL", "http://127.0.0.1:8102/approve")
    host = os.environ.get("SENTINEL_BROKER_HOST", "127.0.0.1")
    port = int(os.environ.get("SENTINEL_BROKER_PORT", "8200"))
    dash_port = int(os.environ.get("AEGIS_DASHBOARD_PORT", "8300"))

    server = build_broker(upstream, _broker_token(), decide=hooks.decide, inspect=hooks.inspect,
                          approver_url=approver, on_error=hooks.on_error, record=hooks.record)
    mcp_app = server.streamable_http_app(host=host)
    servers = [uvicorn.Server(uvicorn.Config(mcp_app, host=host, port=port, log_level="warning"))]
    if dash_port:
        dash = _dashboard_app(engine, asyncio.get_running_loop())
        servers.append(uvicorn.Server(uvicorn.Config(dash, host=host, port=dash_port, log_level="warning")))
    print(f"Aegis broker      http://{host}:{port}/mcp -> {upstream}", flush=True)
    if dash_port:
        print(f"SOC dashboard     http://{host}:{dash_port}/", flush=True)
    print(f"audit log         {engine.broker.audit.path} (system events: {engine.broker.events.path})", flush=True)
    import hashlib

    from ..audit.log import public_pem

    pem = public_pem(engine.broker.audit.key)
    print(f"audit public key  sha256:{hashlib.sha256(pem).hexdigest()[:32]} (pin this when verifying)", flush=True)
    await asyncio.gather(*(s.serve() for s in servers))


def main() -> int:
    asyncio.run(serve())
    return 0
