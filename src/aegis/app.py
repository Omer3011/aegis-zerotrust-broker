"""HTTP front-end: transparent MCP Streamable-HTTP proxy + admin plane + SOC dashboard feed.

Only ``tools/call`` and ``tools/list`` are intercepted; every other JSON-RPC message (initialize,
notifications, resources, pings) passes through unchanged, so the broker stays protocol-compatible.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import time
from collections.abc import Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from .broker import Broker, CallContext
from .config import Settings, get_settings

PASS_RESPONSE_HEADERS = {"mcp-session-id", "content-type", "mcp-protocol-version"}


def _parse_upstream(resp: httpx.Response, want_id: Any) -> dict[str, Any] | None:
    ctype = resp.headers.get("content-type", "")
    if "text/event-stream" in ctype:
        for block in resp.text.split("\n\n"):
            data = "\n".join(ln[5:].lstrip() for ln in block.splitlines() if ln.startswith("data:"))
            if not data:
                continue
            try:
                msg = json.loads(data)
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict) and msg.get("id") == want_id and ("result" in msg or "error" in msg):
                return msg
        return None
    try:
        msg = resp.json()
    except json.JSONDecodeError:
        return None
    if isinstance(msg, list):
        return next((m for m in msg if m.get("id") == want_id), None)
    return msg


def create_app(settings: Settings | None = None, broker: Broker | None = None) -> FastAPI:
    s = settings or get_settings()
    state: dict[str, Any] = {}
    listeners: set[asyncio.Queue] = set()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        b = broker or Broker(s)
        loop = asyncio.get_running_loop()

        def push(rec: dict[str, Any]) -> None:
            for q in list(listeners):
                loop.call_soon_threadsafe(_offer, q, rec)

        b.audit.subscribe(push)
        b.events.subscribe(push)
        b.policy.watch(s.policy_poll_interval_s)
        state["broker"] = b
        state["http"] = httpx.AsyncClient(timeout=httpx.Timeout(s.upstream_timeout_s, connect=5.0))
        yield
        b.policy.stop()
        await state["http"].aclose()

    app = FastAPI(title="Aegis MCP Security Broker", lifespan=lifespan)

    def B() -> Broker:
        return state["broker"]

    async def upstream_post(body: Any, headers: dict[str, str]) -> httpx.Response:
        h = B().adapter.upstream_headers(headers)
        h.setdefault("accept", "application/json, text/event-stream")
        h["content-type"] = "application/json"
        return await state["http"].post(s.upstream_url, content=json.dumps(body), headers=h)

    async def handle_message(msg: dict[str, Any], headers: dict[str, str]) -> tuple[dict[str, Any] | None, httpx.Response | None]:
        method = msg.get("method")
        params = msg.get("params") or {}
        if method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}

            async def forward(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
                fwd = {**msg, "params": {**B().adapter.upstream_params(params), "name": tool, "arguments": arguments}}
                r = await upstream_post(fwd, headers)
                parsed = _parse_upstream(r, msg.get("id"))
                if parsed is None:
                    return {"content": [{"type": "text", "text": f"Upstream returned HTTP {r.status_code}"}], "isError": True}
                if "error" in parsed:
                    return {"content": [{"type": "text", "text": json.dumps(parsed["error"])}], "isError": True}
                return parsed["result"]

            ctx = CallContext(name, args, B().adapter.extract_token(headers, params),
                              B().adapter.claimed_agent(headers, params), msg.get("id"))
            result, _ = await B().handle_call(ctx, forward)
            return {"jsonrpc": "2.0", "id": msg.get("id"), "result": result}, None
        if method == "tools/list":
            r = await upstream_post(msg, headers)
            parsed = _parse_upstream(r, msg.get("id"))
            if parsed and "result" in parsed:
                visible = B().observe_tools(parsed["result"].get("tools", []), B().adapter.extract_token(headers, params),
                                            B().adapter.claimed_agent(headers, params))
                parsed = {**parsed, "result": {**parsed["result"], "tools": visible}}
            return parsed, r
        r = await upstream_post(msg, headers)
        return None, r

    @app.post("/mcp")
    async def mcp_post(request: Request) -> Response:
        headers = {k.lower(): v for k, v in request.headers.items()}
        raw_body = await request.body()
        if len(raw_body) > s.max_request_bytes:
            return JSONResponse({"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32600, "message": f"Request larger than {s.max_request_bytes} bytes"}}, 413)
        try:
            body = json.loads(raw_body)
        except ValueError:  # bad JSON or bad UTF-8
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, 400)
        msgs = body if isinstance(body, list) else [body]
        if len(msgs) == 1:
            out, raw = await handle_message(msgs[0], headers)
            if out is None and raw is not None:  # transparent passthrough
                rh = {k: v for k, v in raw.headers.items() if k.lower() in PASS_RESPONSE_HEADERS}
                return Response(raw.content, status_code=raw.status_code, headers=rh)
            rh = {k: v for k, v in (raw.headers.items() if raw is not None else []) if k.lower() == "mcp-session-id"}
            return JSONResponse(out, headers=rh)
        results = []
        for m in msgs:
            out, raw = await handle_message(m, headers)
            if out is None and raw is not None:
                out = _parse_upstream(raw, m.get("id"))
            if out is not None and "id" in m:
                results.append(out)
        return JSONResponse(results) if results else Response(status_code=202)

    @app.api_route("/mcp", methods=["GET", "DELETE"])
    async def mcp_other(request: Request) -> Response:
        h = B().adapter.upstream_headers({k.lower(): v for k, v in request.headers.items()})
        req = state["http"].build_request(request.method, s.upstream_url, headers=h)
        r = await state["http"].send(req, stream=True)
        rh = {k: v for k, v in r.headers.items() if k.lower() in PASS_RESPONSE_HEADERS}
        return StreamingResponse(r.aiter_raw(), status_code=r.status_code, headers=rh, background=None)

    add_control_plane(app, B, s, listeners)
    return app


def add_control_plane(app: FastAPI, B: Callable[[], Broker], s: Settings, listeners: set[asyncio.Queue]) -> None:
    """Admin API, status, health and SOC dashboard routes (shared by the proxy and the Sentinel server)."""

    protected = {"/", "/dashboard", "/events", "/admin/status", "/dashboard/verify"}

    @app.middleware("http")
    async def dashboard_auth(request: Request, call_next):  # type: ignore[no-untyped-def]
        # Off by default (local judging). With AEGIS_DASHBOARD_TOKEN set, the views that expose audit records need
        # it, as HTTP Basic (any user name; the browser prompts) or as a Bearer token.
        if s.dashboard_token and request.url.path in protected:
            import base64

            auth = request.headers.get("authorization", "")
            given = ""
            if auth.startswith("Bearer "):
                given = auth.removeprefix("Bearer ").strip()
            elif auth.startswith("Basic "):
                try:
                    given = base64.b64decode(auth[6:]).decode("utf-8").split(":", 1)[-1]
                except Exception:  # noqa: BLE001
                    given = ""
            if not hmac.compare_digest(given.encode(), s.dashboard_token.encode()):
                return Response("authentication required", 401, {"WWW-Authenticate": 'Basic realm="Aegis SOC"'})
        return await call_next(request)

    # ---- admin plane -------------------------------------------------------------------------------
    def authorized(request: Request) -> bool:
        if not s.admin_token:
            return False
        got = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        return hmac.compare_digest(got.encode(), s.admin_token.encode())

    @app.post("/admin/policy")
    async def update_policy(request: Request) -> Response:
        if not authorized(request):
            B().events.append("admin_denied", {"endpoint": "/admin/policy", "client": request.client.host if request.client else None})
            return JSONResponse({"error": "unauthorized"}, 401)
        text = (await request.body()).decode("utf-8")
        t0 = time.perf_counter()
        try:
            snap = B().policy.update(text)
        except Exception as e:  # noqa: BLE001
            B().events.append("policy_rejected", {"error": str(e)[:500]})
            return JSONResponse({"error": "invalid policy", "detail": str(e)[:2000]}, 422)
        return JSONResponse({"version": snap.version, "applied_in_ms": round((time.perf_counter() - t0) * 1000, 2)})

    @app.post("/admin/tools/{tool}/approve")
    async def approve_tool(tool: str, request: Request) -> Response:
        if not authorized(request):
            B().events.append("admin_denied", {"endpoint": "/admin/tools/approve", "client": request.client.host if request.client else None})
            return JSONResponse({"error": "unauthorized"}, 401)
        ok = B().pins.approve(tool)
        B().events.append("tool_integrity", {"tool": tool, "event": "approved" if ok else "approve_noop"})
        return JSONResponse({"tool": tool, "approved": ok}, 200 if ok else 404)

    @app.get("/admin/status")
    async def status() -> dict[str, Any]:
        b = B()
        return {"policy_version": b.policy.snapshot.version, "policy_error": b.policy.last_error,
                "trust": b.trust.snapshot(), "pinned_tools": len(b.pins.pins), "drifted_tools": list(b.pins.drifted),
                "audit_seq": b.audit._seq}

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    # ---- SOC dashboard -----------------------------------------------------------------------------
    @app.get("/events")
    async def events(request: Request) -> StreamingResponse:
        q: asyncio.Queue = asyncio.Queue(maxsize=1000)
        listeners.add(q)
        # replay recent history so a freshly opened dashboard isn't empty
        try:
            lines = []
            for path, n in ((B().events.path, 200), (B().audit.path, 2000)):
                if path.exists():
                    lines += path.read_text(encoding="utf-8").splitlines()[-n:]
        except FileNotFoundError:
            lines = []

        async def gen():
            try:
                for ln in lines:
                    yield f"data: {ln}\n\n"
                while not await request.is_disconnected():
                    try:
                        rec = await asyncio.wait_for(q.get(), timeout=15)
                        yield f"data: {json.dumps(rec)}\n\n"
                    except TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                listeners.discard(q)

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.get("/", response_class=HTMLResponse)
    @app.get("/dashboard", response_class=HTMLResponse)
    async def dashboard() -> str:
        return (Path(__file__).parent / "dashboard" / "index.html").read_text(encoding="utf-8")

    @app.post("/dashboard/verify")
    async def dashboard_verify() -> dict[str, Any]:
        import hashlib

        from .audit.log import public_pem
        from .audit.verify import verify

        b = B()
        out = verify(b.audit.path, b.audit.key.public_key()).to_dict()
        out["key_fingerprint"] = "sha256:" + hashlib.sha256(public_pem(b.audit.key)).hexdigest()[:32]
        head = b.audit.path.with_name(b.audit.path.name + ".head")
        try:
            out["head"] = json.loads(head.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            out["head"] = None
        return out


def _offer(q: asyncio.Queue, rec: dict[str, Any]) -> None:
    try:
        q.put_nowait(rec)
    except asyncio.QueueFull:
        pass
