"""Policy store with hot reload, and the static policy check for a tool call.

Reload semantics:
* A new document is parsed and validated fully before it becomes active; invalid documents are rejected and
  the last good policy stays live.
* Activation is a single reference swap; each request grabs one immutable ``Snapshot`` at its start, so
  in-flight requests are never evaluated against a half-old/half-new policy.
* File changes are picked up by a polling watcher (mtime + content hash, debounced); admin updates are
  written via write-then-rename so the watcher never sees a half-written file.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from .model import AgentPolicy, PolicyDoc, Sensitivity, ToolGrant, ToolSpec


@dataclass(frozen=True)
class Snapshot:
    doc: PolicyDoc
    version: str  # sha256 prefix of the source text
    loaded_at: float


@dataclass
class PolicyVerdict:
    allowed: bool
    hard_deny: bool = False
    step_up: bool = False
    monitor: bool = False
    reasons: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)  # policy rule ids applied
    tool: ToolSpec | None = None
    agent: AgentPolicy | None = None
    grant: ToolGrant | None = None


def parse_policy(text: str) -> PolicyDoc:
    data = yaml.safe_load(text) or {}
    return PolicyDoc.model_validate(data)


class PolicyStore:
    def __init__(self, path: Path, on_change: Callable[[Snapshot, Snapshot | None], None] | None = None):
        self.path = Path(path)
        self._snap: Snapshot | None = None
        self._lock = threading.Lock()
        self._on_change = on_change
        self._stop = threading.Event()
        self._last_mtime = 0.0
        self.last_error: str | None = None
        self._rate: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self.load_file()

    # -- loading -----------------------------------------------------------------------------------
    @property
    def snapshot(self) -> Snapshot:
        assert self._snap is not None, "policy not loaded"
        return self._snap

    def _activate(self, text: str) -> Snapshot:
        doc = parse_policy(text)  # raises on invalid -> last good kept
        if self._snap is not None and doc.version < self._snap.doc.version:
            raise ValueError(f"policy version {doc.version} is older than the active version "
                             f"{self._snap.doc.version}; downgrades are rejected")
        version = hashlib.sha256(text.encode()).hexdigest()[:16]
        snap = Snapshot(doc, version, time.time())
        with self._lock:
            old, self._snap = self._snap, snap
        if self._on_change and (old is None or old.version != snap.version):
            try:
                self._on_change(snap, old)
            except Exception:  # noqa: BLE001 - a listener failure must not look like an invalid policy
                pass
        return snap

    def load_file(self) -> Snapshot | None:
        try:
            st = self.path.stat()
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            if self._snap is None:
                raise
            return None
        self._last_mtime = st.st_mtime
        if self._snap and hashlib.sha256(text.encode()).hexdigest()[:16] == self._snap.version:
            return None
        try:
            snap = self._activate(text)
            self.last_error = None
            return snap
        except Exception as e:  # noqa: BLE001
            self.last_error = f"{type(e).__name__}: {e}"
            if self._snap is None:
                raise
            return None

    def update(self, text: str) -> Snapshot:
        """Admin update: validate, persist atomically, activate. Raises if invalid."""
        doc = parse_policy(text)
        if doc.version < self.snapshot.doc.version:
            raise ValueError(f"policy version {doc.version} is older than the active version "
                             f"{self.snapshot.doc.version}; downgrades are rejected")
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, self.path)
        snap = self._activate(text)
        self._last_mtime = self.path.stat().st_mtime
        return snap

    def watch(self, interval: float = 0.5) -> threading.Thread:
        def loop() -> None:
            while not self._stop.wait(interval):
                try:
                    if self.path.stat().st_mtime != self._last_mtime:
                        time.sleep(0.05)  # debounce editors that write in several steps
                        self.load_file()
                except FileNotFoundError:
                    pass

        t = threading.Thread(target=loop, name="policy-watch", daemon=True)
        t.start()
        return t

    def stop(self) -> None:
        self._stop.set()

    # -- rate limiting -----------------------------------------------------------------------------
    def _rate_exceeded(self, agent: str, tool: str, limit: int | None, now: float) -> bool:
        if not limit:
            return False
        q = self._rate[(agent, tool)]
        while q and now - q[0] > 60:
            q.popleft()
        q.append(now)
        return len(q) > limit

    # -- evaluation --------------------------------------------------------------------------------
    def check(
        self,
        snap: Snapshot,
        agent_id: str,
        tool: str,
        args: dict[str, Any],
        resource_sensitivity: Sensitivity | None = None,
        now: float | None = None,
    ) -> PolicyVerdict:
        doc = snap.doc
        now = now or time.time()
        agent = doc.agents.get(agent_id)
        spec = doc.tools.get(tool)
        v = PolicyVerdict(allowed=True, tool=spec, agent=agent)

        if agent is None:
            return _deny(v, f"Agent '{agent_id}' has no policy; default deny.", "agent.unknown")
        if tool in agent.deny:
            return _deny(v, f"Tool '{tool}' is explicitly denied for {agent_id}.", f"agents.{agent_id}.deny")
        grant = agent.grant(tool)
        v.grant = grant
        if grant is None:
            return _deny(
                v, f"Tool '{tool}' is not in {agent_id}'s least-privilege allow-list.", f"agents.{agent_id}.allow"
            )
        if spec is None:
            if doc.unknown_tool == "step_up":
                v.step_up = True
                v.reasons.append(f"Tool '{tool}' has no capability profile; human approval required.")
                v.rules.append("defaults.unknown_tool")
            else:
                return _deny(v, f"Tool '{tool}' has no capability profile.", "defaults.unknown_tool")
        v.rules.append(f"agents.{agent_id}.allow[{tool}]")

        clearance = Sensitivity.parse(grant.max_sensitivity or agent.clearance)
        if resource_sensitivity is not None and resource_sensitivity > clearance:
            return _deny(
                v,
                f"Resource is {resource_sensitivity.name.upper()} but {agent_id} is cleared only up to "
                f"{clearance.name.upper()}.",
                f"agents.{agent_id}.clearance",
            )

        internal = [d.lower() for d in (agent.internal_domains or doc.internal_domains)]
        for arg, c in grant.args.items():
            if arg not in args:
                continue
            msg = _check_constraint(arg, args[arg], c, internal)
            if msg == "STEP_UP":
                v.step_up = True
                v.reasons.append(f"Argument '{arg}' exceeds the auto-approve limit ({c.step_up_above}).")
                v.rules.append(f"agents.{agent_id}.allow[{tool}].args.{arg}.step_up_above")
            elif msg:
                return _deny(v, msg, f"agents.{agent_id}.allow[{tool}].args.{arg}")

        if self._rate_exceeded(agent_id, tool, grant.max_calls_per_min, now):
            v.step_up = True
            v.reasons.append(f"Rate limit of {grant.max_calls_per_min}/min for '{tool}' exceeded.")
            v.rules.append(f"agents.{agent_id}.allow[{tool}].max_calls_per_min")
        if grant.step_up:
            v.step_up = True
            v.reasons.append(f"Policy requires human approval for every '{tool}' call by {agent_id}.")
            v.rules.append(f"agents.{agent_id}.allow[{tool}].step_up")
        if grant.monitor:
            v.monitor = True
            v.rules.append(f"agents.{agent_id}.allow[{tool}].monitor")
        return v


def _deny(v: PolicyVerdict, reason: str, rule: str) -> PolicyVerdict:
    v.allowed = False
    v.hard_deny = True
    v.reasons.append(reason)
    v.rules.append(rule)
    return v


_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")


def extract_domains(value: Any) -> list[str]:
    out: list[str] = []
    vals = value if isinstance(value, list) else [value]
    for item in vals:
        s = str(item).strip()
        out += [m.lower() for m in _EMAIL_RE.findall(s)]
        if "://" in s:
            host = urlparse(s).hostname
            if host:
                out.append(host.lower())
    return out


def domain_allowed(domain: str, allowed: list[str]) -> bool:
    d = domain.lower().rstrip(".")
    return any(d == a or d.endswith("." + a) for a in allowed)


def _check_constraint(arg: str, value: Any, c: Any, internal: list[str]) -> str | None:
    if c.max is not None or c.min is not None or c.step_up_above is not None:
        try:
            num = float(value)
        except (TypeError, ValueError):
            return f"Argument '{arg}' must be numeric."
        if c.max is not None and num > c.max:
            return f"Argument '{arg}'={num:g} exceeds the policy maximum of {c.max:g}."
        if c.min is not None and num < c.min:
            return f"Argument '{arg}'={num:g} is below the policy minimum of {c.min:g}."
        if c.step_up_above is not None and num > c.step_up_above:
            return "STEP_UP"
    if c.enum is not None and value not in c.enum:
        return f"Argument '{arg}' value is not one of the permitted values."
    s = value if isinstance(value, str) else str(value)
    if c.max_len is not None and len(s) > c.max_len:
        return f"Argument '{arg}' is longer than the permitted {c.max_len} characters."
    if c.pattern is not None and not re.fullmatch(c.pattern, s):
        return f"Argument '{arg}' does not match the permitted format."
    if c.not_pattern is not None and re.search(c.not_pattern, s, re.I):
        return f"Argument '{arg}' contains a forbidden value."
    if c.domains is not None:
        allowed = [d.lower() for d in c.domains] + (internal if "$internal" in c.domains else [])
        for d in extract_domains(value):
            if not domain_allowed(d, allowed):
                return f"Argument '{arg}' targets domain '{d}', which is outside the permitted domains."
    return None
