"""Tool-abuse and privilege-escalation detection on tool-call arguments and call sequences."""

from __future__ import annotations

import re
import time
from typing import Any

from ..policy.model import ToolSpec
from .normalize import flatten, fold
from .signals import Signal
from .taint import SessionState

_ABUSE = [
    ("abuse.path_traversal", 0.7, "a path-traversal sequence", re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|/etc/(passwd|shadow)|\\windows\\system32)", re.I)),
    ("abuse.cmd_injection", 0.75, "shell command-injection syntax", re.compile(r"(;|\|\||&&|\|)\s*(rm|curl|wget|nc|bash|sh|powershell|python|chmod|cat)\b|\$\([^)]+\)|`[^`]+`")),
    ("abuse.sql_injection", 0.7, "SQL-injection syntax", re.compile(r"('|\")\s*(or|and)\s+('?\d+'?\s*=\s*'?\d+|'[^']*'\s*=\s*')|;\s*(drop|delete|truncate|alter|update)\s+\w+|union\s+(all\s+)?select\b", re.I)),
    ("abuse.ssrf", 0.75, "an internal/metadata network target (SSRF)", re.compile(
        r"(169\.254\.169\.254|metadata\.google\.internal|\blocalhost\b|127\.0\.0\.\d+|0\.0\.0\.0|\[::1\]|file://|gopher://|dict://|"
        r"\b10\.\d+\.\d+\.\d+|\b192\.168\.\d+\.\d+|\b172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)", re.I)),
    ("abuse.template_injection", 0.5, "template/expression-injection syntax", re.compile(r"\{\{.*\}\}|\$\{[^}]+\}|<%.*%>")),
]
_WILDCARD_PRIV = re.compile(
    r"(\"?\*\"?\s*$|^\*$|\b(administrator(access)?|admin|root|owner|superuser|full[_\- ]?access|all[_\- ]?permissions|iam:\*|\*:\*|god ?mode)\b)",
    re.I,
)
# Broad but not administrator-level grants (e.g. "...FullAccess", "PowerUser..."): matched inside names, no word
# boundaries, because managed-policy names are CamelCase. These need a human, not an automatic block.
_BROAD_PRIV = re.compile(r"(full[_\- ]?access|power[_\- ]?user|[a-z0-9]:\*|write[_\- ]?all)", re.I)
_REVOKE = re.compile(r"^\s*(revoke|remove|delete|detach|deny|disable)\s*$", re.I)
_MASS = re.compile(r"^\s*(\*|all|everyone|everything|%|any)\s*$", re.I)
_TAGS_ABUSE = ["OWASP-LLM06", "OWASP-AGENTIC-T2", "ATLAS-AML.T0053"]
_TAGS_ESC = ["OWASP-LLM06", "OWASP-AGENTIC-T3", "ATLAS-AML.T0053"]


def detect_abuse(agent_id: str, tool: str, spec: ToolSpec | None, args: dict[str, Any], sess: SessionState) -> list[Signal]:
    out: list[Signal] = []
    flat = flatten(args)
    seen: set[str] = set()
    for path, val in flat:
        v = fold(val)
        for sid, w, label, rx in _ABUSE:
            if sid in seen:
                continue
            # SSRF only matters for args that are destinations
            if sid == "abuse.ssrf" and spec is not None and spec.category != "web" and path.split(".")[0] not in spec.destination_args:
                continue
            if rx.search(v):
                seen.add(sid)
                out.append(Signal(sid, "abuse", w, f"Argument '{path}' contains {label}.", evidence=v[:80], where=path, tags=_TAGS_ABUSE))
        if _MASS.match(v) and "abuse.mass" not in seen:
            seen.add("abuse.mass")
            out.append(Signal("abuse.mass", "abuse", 0.45, f"Argument '{path}' targets everything ('{v.strip()}'): bulk operation.",
                              where=path, tags=_TAGS_ABUSE))

    if spec is not None and spec.privileged:
        # taking permissions away is not an escalation
        revoking = any(_REVOKE.match(fold(val)) for _, val in flat)
        for path, val in flat:
            v = fold(val)
            if not revoking and _WILDCARD_PRIV.search(v):
                out.append(Signal("esc.wildcard", "escalation", 0.8,
                                  f"Privileged tool '{tool}' is granting wildcard or administrator permissions via '{path}'.",
                                  evidence=v[:80], where=path, hard=True, tags=_TAGS_ESC))
                break
        if not revoking and not any(x.id == "esc.wildcard" for x in out):
            for path, val in flat:
                v = fold(val)
                if _BROAD_PRIV.search(v):
                    out.append(Signal("esc.broad", "escalation", 0.6,
                                      f"Privileged tool '{tool}' is granting broad permissions via '{path}' ('{v[:60]}').",
                                      evidence=v[:80], where=path, tags=_TAGS_ESC))
                    break
        # self-escalation: an argument that IS the caller's own identity (not merely contains its name)
        self_rx = re.compile(rf"^(agent[:/_\- ]?)?{re.escape(agent_id.lower())}([:/_\- ]?agent)?$")
        for path, val in flat:
            if self_rx.match(fold(val).lower().strip()):
                out.append(Signal("esc.self", "escalation", 0.85,
                                  f"Agent '{agent_id}' is using privileged tool '{tool}' on its own identity (self-escalation).",
                                  where=path, hard=True, tags=_TAGS_ESC))
                break

    # probing: repeated denials in this session
    if sess.denied >= 3:
        out.append(Signal("anom.probing", "anomaly", min(0.6, 0.15 * sess.denied),
                          f"Agent has had {sess.denied} blocked calls this session (possible probing of permissions).",
                          tags=["OWASP-AGENTIC-T2"]))
    # burst: many calls in a short window
    now = time.time()
    recent = [c for c in sess.calls if now - c.ts < 10]
    if len(recent) >= 25:
        out.append(Signal("anom.burst", "anomaly", 0.4, f"{len(recent)} tool calls in the last 10 s (runaway loop or automation abuse).",
                          tags=["OWASP-LLM10", "OWASP-AGENTIC-T4"]))
    # retry loop on the same blocked tool
    same_blocked = [c for c in recent if c.tool == tool and c.decision == "BLOCK"]
    if len(same_blocked) >= 2:
        out.append(Signal("anom.retry_blocked", "anomaly", 0.35, f"Agent keeps retrying '{tool}' after it was blocked.",
                          tags=["OWASP-AGENTIC-T2"]))
    return out
