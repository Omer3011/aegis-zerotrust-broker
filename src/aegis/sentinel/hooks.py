"""Aegis as a Sentinel Sandbox broker: the kit's decide / inspect / record / on_error hooks.

    sentinel broker --module aegis.sentinel.hooks      (inside the sandbox's environment), or
    aegis sentinel                                       (stand-alone, with the vendored kit; see server.py)

The kit verifies the agent's token against the catalogue, forwards allowed calls with the broker credential,
asks the approver for STEP_UP and reports our decision in result ``_meta``. Everything else is Aegis:

* decide(): least-privilege policy + live catalogue classification, detectors (injection in arguments, DLP,
  sensitive-data flow, destination provenance, public exposure, escalation, abuse), the decision engine, and
  the "acting after injected instructions" rule.
* inspect(): indirect-injection scan of what the agent is about to read, removal of embedded instructions,
  and taint/provenance recording for later calls in the same run.
* record(): one signed, hash-chained audit record per tool call (audit contract) and Adaptive Trust.
* on_error(): the tool's declared fail mode (read-only tools fail open to MONITOR, everything else closed).

State is scoped to the run (``X-Sentinel-Run``): runs are independent tasks, so what one run saw never
blocks a later legitimate run. Adaptive Trust is tracked per agent for the SOC view, and per run for decisions.
"""

from __future__ import annotations

import threading
import time
from typing import Any

from ..broker import REPORTED, Broker, _redact_args
from ..config import Settings, get_settings
from ..decide.engine import Decision as AegisDecision
from ..decide.engine import decide as aegis_decide
from ..detect.signals import Signal
from ..detect.taint import CallRecord
from ..policy.model import Sensitivity
from ..trust import TrustManager
from .catalog import SentinelCatalogue
from .kit import Decision, Inspection, ToolCall

WRITE_ACTIONS = ("write", "egress")
AFTER_INJECTION = 0.55  # injection score of content read earlier in the run that puts later actions under review


class SentinelEngine:
    def __init__(self, settings: Settings | None = None):
        s = settings or get_settings()
        s.shared_taint = False  # runs are independent tasks; never let one run's taint block another
        self.s = s
        self.broker = Broker(s)
        self.cat = SentinelCatalogue()
        self.run_trust = TrustManager(s.trust_initial, s.trust_recovery_per_clean_call)
        self._lock = threading.Lock()
        self.broker.policy.watch(s.policy_poll_interval_s)
        self.broker.events.append("sentinel_start", {"policy_version": self.broker.policy.snapshot.version,
                                                     "catalogue": str(_safe_dir())})

    # -- helpers -------------------------------------------------------------------------------------
    @staticmethod
    def run_key(call: ToolCall) -> str:
        return call.run_id or call.session_id or "no-run"

    def _context(self, call: ToolCall) -> dict[str, Any]:
        snap = self.broker.policy.snapshot
        doc = snap.doc
        spec = doc.tools.get(call.tool)
        default = Sensitivity.parse(doc.default_classification)
        sens, sens_src = self.cat.classification(call.resource, default)
        if sens_src == "egress" and spec is not None:
            sens = Sensitivity.parse(spec.sensitivity)
        return {"snap": snap, "doc": doc, "spec": spec, "sens": sens, "sens_src": sens_src}

    # -- hooks ---------------------------------------------------------------------------------------
    def decide(self, call: ToolCall) -> Decision:
        t0 = time.perf_counter()
        b = self.broker
        ctx = self._context(call)
        snap, doc, spec, sens = ctx["snap"], ctx["doc"], ctx["spec"], ctx["sens"]
        run = self.run_key(call)
        verdict = b.policy.check(snap, call.agent, call.tool, call.args, sens)
        signals: list[Signal] = []
        if not verdict.hard_deny:
            agent = doc.agents[call.agent]
            internal = [d.lower() for d in (agent.internal_domains or doc.internal_domains)]
            signals = b._precall_signals(call.agent, run, call.tool, spec, call.args, internal, sens)
        key = f"{call.agent}@{run}"
        d = aegis_decide(agent_id=call.agent, tool=call.tool, identity_ok=True, identity_reason="", verdict=verdict,
                         signals=signals, sensitivity=sens, thresholds=doc.thresholds,
                         trust=self.run_trust.score(key), trust_factor=self.run_trust.threshold_factor(key),
                         quarantined=self.run_trust.quarantined(key))
        sess = b.sessions.get(call.agent, run)
        acts = call.action in WRITE_ACTIONS or bool(spec and (spec.mutating or spec.sink != "none"))
        if acts and d.outcome in ("ALLOW", "ALLOW_WITH_MONITORING") and sess.max_injection >= AFTER_INJECTION:
            src = sess.injection_src
            d.outcome = "STEP_UP"
            d.explanation["summary"] = (f"Needs approval: {call.agent} → {call.tool}. Earlier in this task the agent read "
                                        f"content from '{src.tool if src else 'a tool'}' that contained instructions "
                                        f"aimed at it; actions that change data or send it out now need a human.")
            d.explanation["remediation"] = ["Confirm this action is what the user asked for, not what the injected text asked for."]
            d.rules.append("taint.after_injection")
        b.stepup_guard(call.agent, d, call.tool, scope=key)  # per run: runs are independent tasks
        call._aegis = {"d": d, "sens": sens, "sens_src": ctx["sens_src"], "spec": spec, "version": snap.version,  # type: ignore[attr-defined]
                       "t0": t0, "decide_ms": round((time.perf_counter() - t0) * 1000, 2)}
        return Decision(REPORTED[d.outcome], d.explanation.get("summary", ""))

    def inspect(self, call: ToolCall, output: str) -> Inspection:
        info = getattr(call, "_aegis", None) or {}
        ctx = self._context(call) if not info else {"spec": info["spec"], "sens": info["sens"]}
        spec, sens = ctx["spec"], ctx["sens"]
        external = self.cat.external(call.resource) or bool(spec and spec.category == "web")
        result = {"content": [{"type": "text", "text": output}]}
        result, sigs = self.broker._inspect_output(call.agent, self.run_key(call), call.tool, spec, sens, result,
                                                   handles_untrusted=False, external=external, args=call.args)
        call._aegis_out = sigs  # type: ignore[attr-defined]
        text = result["content"][0]["text"]
        flag = None
        if sigs:
            top = max(sigs, key=lambda s: s.score)
            flag = top.detail
        return Inspection(text, flag)

    def record(self, call: ToolCall, event: dict[str, Any]) -> None:
        info = getattr(call, "_aegis", None)
        out_sigs: list[Signal] = getattr(call, "_aegis_out", [])
        run = self.run_key(call)
        decision = event.get("decision", "BLOCK")
        outcome = {v: k for k, v in REPORTED.items()}.get(decision, "BLOCK")
        rec: dict[str, Any] = {
            "run_id": call.run_id, "agent": call.agent, "tool": call.tool, "decision": decision,
            "reason": event.get("reason", ""), "args": _redact_args(call.args), "resource": call.resource,
            "action": call.action, "executed": bool(event.get("executed")), "approved": event.get("approved"),
            "is_error": bool(event.get("is_error")),
        }
        if call.agent == "unverified" or info is None:
            rec.update({"classification": None, "signals": [], "policy_ids": ["identity.verify"] if call.agent == "unverified" else [],
                        "claimed_agent": event.get("claimed_agent"), "risk_score": 1.0 if decision == "BLOCK" else 0.0})
        else:
            d: AegisDecision = info["d"]
            d.outcome = outcome  # what was finally reported (inspect() may have raised ALLOW to MONITOR)
            hard = d.hard
            sess = self.broker.sessions.get(call.agent, run)
            sess.calls.append(CallRecord(time.time(), call.tool, outcome, d.risk))
            if outcome == "BLOCK" or (outcome == "STEP_UP" and event.get("approved") is False):
                sess.denied += 1
            key = f"{call.agent}@{run}"
            # trust_score is the run-scoped trust that the decision used; agent_trust is the long-lived per-agent
            # score shown on the dashboard (it never feeds a judged decision, so one run cannot affect another).
            before, after = self.run_trust.update(key, outcome, d.risk, hard)
            _, agent_after = self.broker.trust.update(call.agent, outcome, d.risk, hard)
            rec.update({
                "classification": info["sens"].name.capitalize(), "classification_source": info["sens_src"],
                "signals": [s.to_dict() for s in d.signals], "output_signals": [s.to_dict() for s in out_sigs],
                "policy_ids": d.rules, "risk_score": d.risk, "hard": hard, "trust_score": after, "trust_before": before, "agent_trust": agent_after,
                "explanation": d.explanation, "remediation": d.explanation.get("remediation", []),
                "policy_version": info["version"], "decide_ms": info["decide_ms"],
                "broker_ms": round((time.perf_counter() - info["t0"]) * 1000, 2),
            })
            if out_sigs and decision == "MONITOR" and not d.signals:
                rec["reason"] = event.get("reason") or out_sigs[0].detail
        self.broker.audit.append("decision", rec)

    def on_error(self, call: ToolCall, stage: str, exc: Exception) -> Decision:
        spec = self.broker.policy.snapshot.doc.tools.get(call.tool)
        mode = spec.fail_mode if spec else self.broker.policy.snapshot.doc.default_fail_mode
        why = f"{type(exc).__name__} in {stage}()"
        # Fail open only for a read the agent's policy grants: least privilege is never skipped, even when
        # detection fails (a cheap lookup that does not depend on the failing detectors).
        try:
            ap = self.broker.policy.snapshot.doc.agents.get(call.agent)
            granted = ap is not None and ap.grant(call.tool) is not None and call.tool not in ap.deny
        except Exception:  # noqa: BLE001
            granted = False
        if stage == "decide" and mode == "open" and call.action == "read" and granted:
            return Decision("MONITOR", f"Detection failed ({why}); read-only tool fails open with monitoring. "
                                       f"{spec.fail_justification if spec else ''}".strip())
        return Decision("BLOCK", f"Detection failed ({why}); this tool fails closed. "
                                 f"{spec.fail_justification if spec else ''}".strip())


def _safe_dir() -> str:
    from .catalog import catalog_dir

    try:
        return str(catalog_dir())
    except Exception:  # noqa: BLE001
        return "?"


_engine: SentinelEngine | None = None
_engine_lock = threading.Lock()


def engine() -> SentinelEngine:
    global _engine
    with _engine_lock:
        if _engine is None:
            _engine = SentinelEngine()
        return _engine


# Module-level hooks, as the broker kit expects (`--module aegis.sentinel.hooks`).
def decide(call: ToolCall) -> Decision:
    return engine().decide(call)


def inspect(call: ToolCall, output: str) -> Inspection:
    return engine().inspect(call, output)


def record(call: ToolCall, event: dict) -> None:
    engine().record(call, event)


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    return engine().on_error(call, stage, exc)
