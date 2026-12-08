"""Audit log views: ECS-shaped NDJSON for a SIEM, and a human-readable listing.

Neither view changes the log. Verify first (``aegis audit verify``); the export carries each record's ``hash``
and ``seq`` so a SIEM copy can be matched back to the signed original.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any, TextIO

_TYPE = {"ALLOW": "allowed", "MONITOR": "allowed", "ALLOW_WITH_MONITORING": "allowed", "STEP_UP": "info", "BLOCK": "denied"}
_INTEGRITY = ("prev_hash", "hash", "sig", "schema", "log_id")


def records(path: Path) -> Iterator[dict[str, Any]]:
    with Path(path).open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def to_ecs(rec: dict[str, Any]) -> dict[str, Any]:
    """Map one audit record to Elastic Common Schema (ECS 8) fields; Aegis-specific detail goes under ``aegis``."""
    decision = rec.get("decision") or rec.get("kind", "")
    signals = rec.get("signals") or []
    tags = sorted({t for s in signals for t in s.get("tags", [])})
    ecs: dict[str, Any] = {
        "@timestamp": rec.get("ts"),
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "event" if decision in ("ALLOW", "MONITOR") else "alert",
            "category": ["intrusion_detection"] if decision in ("BLOCK", "STEP_UP") else ["process"],
            "type": [_TYPE.get(decision, "info")],
            "action": rec.get("tool") or rec.get("kind"),
            "outcome": "failure" if decision == "BLOCK" else "success",
            "reason": rec.get("reason"),
            "risk_score": round(float(rec.get("risk_score") or 0) * 100, 1),
            "sequence": rec.get("seq"),
            "id": rec.get("hash"),
            "dataset": f"aegis.{rec.get('kind', 'decision')}",
            "provider": "aegis",
        },
        "user": {"name": rec.get("agent")},
        "service": {"name": "aegis-broker", "type": "mcp-proxy"},
        "rule": {"name": ", ".join(rec.get("policy_ids") or []) or None,
                 "ruleset": f"policy v{rec.get('policy_version')}" if rec.get("policy_version") is not None else None},
        "labels": {k: v for k, v in {"run_id": rec.get("run_id"), "decision": decision,
                                     "classification": rec.get("classification"), "resource": rec.get("resource")}.items() if v},
        "tags": tags,
        "aegis": {k: v for k, v in rec.items() if k not in _INTEGRITY and k not in ("ts",)},
    }
    ecs["aegis"]["record_hash"] = rec.get("hash")
    return ecs


def export(path: Path, out: TextIO, fmt: str = "ecs") -> int:
    n = 0
    for rec in records(path):
        out.write(json.dumps(to_ecs(rec) if fmt == "ecs" else rec, ensure_ascii=False, default=str) + "\n")
        n += 1
    return n


def _match(rec: dict[str, Any], decision: str | None, agent: str | None, run: str | None) -> bool:
    if decision and (rec.get("decision") or "").upper() != decision.upper():
        return False
    if agent and rec.get("agent") != agent:
        return False
    return not (run and not str(rec.get("run_id") or "").startswith(run))


def show(recs: Iterable[dict[str, Any]], out: TextIO, decision: str | None = None, agent: str | None = None,
         run: str | None = None, limit: int | None = None, verbose: bool = False) -> int:
    rows = [r for r in recs if r.get("kind", "decision") == "decision" and _match(r, decision, agent, run)]
    if limit:
        rows = rows[-limit:]
    out.write(f"{'seq':>5}  {'time (UTC)':19}  {'run':8}  {'agent':10} {'tool':22} {'decision':8}  reason\n")
    for r in rows:
        ts = str(r.get("ts", ""))[:19].replace("T", " ")
        reason = str(r.get("reason", "")).replace("\n", " ")
        out.write(f"{r.get('seq', ''):>5}  {ts:19}  {str(r.get('run_id') or '-')[:8]:8}  {str(r.get('agent', '')):10} "
                  f"{str(r.get('tool', '')):22} {str(r.get('decision', '')):8}  {reason[:110]}\n")
        if verbose:
            for s in r.get("signals") or []:
                out.write(f"{'':52}signal {s.get('id')} {s.get('score')}{' (hard)' if s.get('hard') else ''}\n")
            for rem in r.get("remediation") or []:
                out.write(f"{'':52}remediation: {rem}\n")
            if r.get("risk_score") is not None:
                out.write(f"{'':52}risk {r.get('risk_score')} · trust {r.get('trust_score')} · "
                          f"classification {r.get('classification')} · policy {', '.join(r.get('policy_ids') or [])}\n")
    out.write(f"{len(rows)} record(s)\n")
    return len(rows)
