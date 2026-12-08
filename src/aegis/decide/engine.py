"""Zero-trust decision engine: identity + policy + signals + resource sensitivity + trust -> outcome.

Order of evaluation
1. Identity failure            -> BLOCK (hard, always fail-closed)
2. Policy hard deny            -> BLOCK (hard)
3. Any hard signal             -> BLOCK
4. Risk score (noisy-OR over per-family maxima, scaled by sensitivity/impact) vs trust-adjusted thresholds
   - BLOCK by score requires >= 2 independent families; a single family caps at STEP_UP (false-block guard)
5. Policy floors: grant.step_up -> >= STEP_UP, grant.monitor -> >= MONITOR; quarantined agent -> >= STEP_UP on
   impactful tools.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..detect.signals import Signal
from ..policy.engine import PolicyVerdict
from ..policy.model import Sensitivity, Thresholds, ToolSpec
from .explain import explain

ORDER = ["ALLOW", "ALLOW_WITH_MONITORING", "STEP_UP", "BLOCK"]

FAMILY_WEIGHT = {
    "identity": 1.0, "policy": 1.0, "injection": 0.8, "indirect_injection": 0.9, "exfiltration": 1.0,
    "abuse": 0.9, "escalation": 1.0, "toolpin": 0.9, "anomaly": 0.6,
}


def _max(a: str, b: str) -> str:
    return a if ORDER.index(a) >= ORDER.index(b) else b


@dataclass
class Decision:
    outcome: str
    risk: float
    hard: bool
    signals: list[Signal]
    rules: list[str]
    explanation: dict
    trust_before: float = 0.0
    trust_after: float = 0.0
    extra: dict = field(default_factory=dict)

    @property
    def forwarded(self) -> bool:
        return self.outcome in ("ALLOW", "ALLOW_WITH_MONITORING")


def impact(spec: ToolSpec | None) -> float:
    if spec is None:
        return 1.0
    i = 0.0
    i += 0.35 if spec.sink == "external" else (0.1 if spec.sink == "internal" else 0)
    i += 0.25 if spec.mutating else 0
    i += 0.3 if spec.privileged else 0
    i += 0.2 if spec.category in ("payments", "iam") else 0
    return min(1.0, i)


def risk_score(signals: list[Signal], sens: Sensitivity, spec: ToolSpec | None, injection_discount: float = 1.0) -> tuple[float, set[str]]:
    # within a family, distinct techniques corroborate each other (noisy-OR over distinct signal ids, capped)
    per_family_ids: dict[str, dict[str, float]] = {}
    for s in signals:
        w = FAMILY_WEIGHT.get(s.family, 0.7) * s.score
        if s.family in ("injection", "indirect_injection"):
            w *= injection_discount
        ids = per_family_ids.setdefault(s.family, {})
        ids[s.id] = max(ids.get(s.id, 0.0), w)
    per_family: dict[str, float] = {}
    for fam, ids in per_family_ids.items():
        q = 1.0
        for v in ids.values():
            q *= 1 - min(1.0, v)
        per_family[fam] = min(0.95, 1 - q)
    p = 1.0
    for v in per_family.values():
        p *= 1 - min(1.0, v)
    base = 1 - p
    # sensitivity & impact scale the base risk (0.8x for public/read-only up to 1.3x for restricted/privileged)
    scale = 0.8 + 0.1 * int(sens) + 0.2 * impact(spec)
    families = {f for f, v in per_family.items() if v >= 0.2}
    return min(1.0, base * scale), families


def decide(
    *,
    agent_id: str,
    tool: str,
    identity_ok: bool,
    identity_reason: str,
    verdict: PolicyVerdict | None,
    signals: list[Signal],
    sensitivity: Sensitivity,
    thresholds: Thresholds,
    trust: float,
    trust_factor: float,
    quarantined: bool,
) -> Decision:
    rules = list(verdict.rules) if verdict else []
    policy_reasons = list(verdict.reasons) if verdict else []
    spec = verdict.tool if verdict else None
    agent = verdict.agent if verdict else None

    def done(outcome: str, risk: float, hard: bool, extra_reasons: list[str] | None = None) -> Decision:
        return Decision(outcome, round(risk, 3), hard, signals, rules,
                        explain(outcome, agent_id, tool, risk, trust, signals, policy_reasons, rules, extra_reasons))

    if not identity_ok:
        signals = [Signal("id.invalid", "identity", 1.0, identity_reason, hard=True, tags=["OWASP-AGENTIC-T9"])] + signals
        rules.append("identity.verify")
        return done("BLOCK", 1.0, True)
    if verdict is not None and verdict.hard_deny:
        return done("BLOCK", 1.0, True)
    hard = [s for s in signals if s.hard]
    if hard:
        r, _ = risk_score(signals, sensitivity, spec)
        return done("BLOCK", max(r, 0.9), True)

    discount = 0.5 if (agent is not None and agent.handles_untrusted_content) else 1.0
    risk, families = risk_score(signals, sensitivity, spec, discount)
    t = thresholds
    f = trust_factor
    if risk >= t.block * f:
        outcome = "BLOCK" if len(families) >= 2 else "STEP_UP"
    elif risk >= t.step_up * f:
        outcome = "STEP_UP"
    elif risk >= t.monitor * f:
        outcome = "ALLOW_WITH_MONITORING"
    else:
        outcome = "ALLOW"

    extra: list[str] = []
    if verdict is not None:
        if verdict.step_up:
            outcome = _max(outcome, "STEP_UP")
        if verdict.monitor:
            outcome = _max(outcome, "ALLOW_WITH_MONITORING")
    if quarantined and impact(spec) >= 0.25:
        outcome = _max(outcome, "STEP_UP")
        extra.append(f"{agent_id}'s trust score ({trust:.2f}) is below the quarantine level; impactful actions need approval.")
        rules.append("trust.quarantine")
    if spec is not None and spec.untrusted_output and outcome == "ALLOW" and signals:
        outcome = "ALLOW_WITH_MONITORING"
    return done(outcome, risk, False, extra)
