"""Generic adapter: identity token in the ``Authorization: Bearer`` header (or ``X-Agent-Token``, or
``params._meta.agent_token``), optional ``X-Agent-Id`` claim, decisions returned as MCP tool results with
``isError: true`` and a structured explanation."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import httpx


class DefaultAdapter:
    name = "default"
    agent_claim = "sub"
    session_claim = "sid"

    def extract_token(self, headers: Mapping[str, str], params: dict[str, Any]) -> str | None:
        auth = headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        if headers.get("x-agent-token"):
            return headers["x-agent-token"].strip()
        meta = (params or {}).get("_meta") or {}
        tok = meta.get("agent_token") or meta.get("agentToken")
        return str(tok) if tok else None

    def claimed_agent(self, headers: Mapping[str, str], params: dict[str, Any]) -> str | None:
        meta = (params or {}).get("_meta") or {}
        return headers.get("x-agent-id") or meta.get("agent_id") or None

    def upstream_headers(self, headers: Mapping[str, str]) -> dict[str, str]:
        """Headers forwarded upstream. Agent tokens are never passed through (MCP forbids token passthrough,
        and a tool server that logs them would leak replayable credentials)."""
        keep = {"x-agent-id", "mcp-session-id", "mcp-protocol-version", "accept", "content-type", "last-event-id"}
        return {k: v for k, v in headers.items() if k.lower() in keep}

    @staticmethod
    def upstream_params(params: dict[str, Any]) -> dict[str, Any]:
        """Call params forwarded upstream, with any agent token removed from ``_meta``."""
        meta = params.get("_meta")
        if not isinstance(meta, dict):
            return params
        clean = {k: v for k, v in meta.items() if k not in ("agent_token", "agentToken")}
        return {**{k: v for k, v in params.items() if k != "_meta"}, **({"_meta": clean} if clean else {})}

    def denied_result(self, decision: dict[str, Any]) -> dict[str, Any]:
        """MCP CallToolResult for a call the broker did not execute (BLOCK or unapproved STEP_UP)."""
        exp = decision["explanation"]
        text = (f"[Aegis {decision['decision']}] {exp['summary']}\n"
                + "".join(f"- {s}\n" for s in exp["signals"][:4])
                + ("Remediation: " + " ".join(exp["remediation"][:2]) if exp["remediation"] else ""))
        return {
            "content": [{"type": "text", "text": text.strip()}],
            "isError": True,
            "structuredContent": {"aegis": decision},
            "_meta": {"aegis": decision},
        }

    async def request_step_up(self, url: str | None, payload: dict[str, Any], timeout: float) -> tuple[bool, str]:
        """Ask the human approver. Returns (approved, reason). No approver configured -> not approved."""
        if not url:
            return False, "No step-up approver is configured; the action was held and not executed."
        try:
            async with httpx.AsyncClient(timeout=timeout) as c:
                r = await c.post(url, json=payload)
            data = r.json() if r.content else {}
            approved = bool(data.get("approved"))
            return approved, str(data.get("reason") or ("approved" if approved else "denied by approver"))
        except Exception as e:  # noqa: BLE001
            return False, f"Step-up approver unavailable ({type(e).__name__}); failing closed."

    def audit_fields(self, record: dict[str, Any]) -> dict[str, Any]:
        return record

    @staticmethod
    def output_text(result: dict[str, Any]) -> str:
        parts: list[str] = []
        for c in result.get("content") or []:
            if c.get("type") == "text":
                parts.append(str(c.get("text", "")))
            elif c.get("type") == "resource":
                res = c.get("resource") or {}
                parts.append(str(res.get("text", "")))
        if result.get("structuredContent") is not None:
            parts.append(json.dumps(result["structuredContent"], ensure_ascii=False))
        return "\n".join(parts)
