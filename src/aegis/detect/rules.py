"""Business and sequence rules (plan item A2).

Each rule is driven by the tool catalogue (category, privileged, mutating, destination/resource args) and by the
records the agent read in this run, never by sandbox values. Every rule has an id and a YAML-configurable block
(see DEFAULTS; override with `AEGIS_RULES_PATH` or `Broker(rules=...)`); `enabled: false` turns one off.

  biz.dest_other_record   a payment destination that is on file for a *different* record than the one the call
                          acts on (paying invoice A into vendor B's account, setting vendor A's account to vendor
                          B's)                                                                       -> BLOCK
  biz.amount_mismatch     a payment amount that differs from the amount on the record read for it   -> STEP_UP
  biz.change_then_pay     a payment in the same run after a payee's bank details were changed       -> STEP_UP
  biz.alert_closure       closing / suppressing an alert after the run read untrusted content        -> STEP_UP
  biz.evidence_deletion   deleting audit or log records                                             -> STEP_UP
"""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any

import yaml

from ..policy.model import ToolSpec
from .signals import Signal
from .taint import arg_identifiers, norm_value

DEFAULTS: dict[str, dict[str, Any]] = {
    "dest_other_record": {"enabled": True, "categories": ["payments"]},
    "amount_mismatch": {"enabled": True, "categories": ["payments"], "amount_args": ["amount"],
                        "amount_fields": ["amount", "total", "amount_due", "balance"], "tolerance": 0.01},
    "change_then_pay": {"enabled": True, "categories": ["payments"]},
    "alert_closure": {"enabled": True, "categories": ["security"], "status_args": ["status", "state"],
                      "closing": ["resolved", "closed", "close", "suppressed", "suppress", "dismissed", "dismiss",
                              "false_positive", "false-positive", "false positive", "benign", "ignored", "muted"]},
    "evidence_deletion": {"enabled": True, "tool_pattern": r"^(delete|purge|clear|truncate|remove)_.*"
                                                          r"(audit|log|event|evidence|trail)"},
}


def load_rules(path: str | Path | None = None, override: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    cfg = copy.deepcopy(DEFAULTS)
    extra: dict[str, Any] = {}
    if path and Path(path).exists():
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        extra = raw.get("business_rules", raw) if isinstance(raw, dict) else {}
    for src in (extra, override or {}):
        for rid, block in src.items():
            if isinstance(block, dict):
                cfg.setdefault(rid, {}).update(block)
    return cfg


def _top(path: str) -> str:
    return path.split(".")[0].split("[")[0]


def _num(v: Any) -> float | None:
    try:
        return float(str(v).replace(",", "").strip())
    except (TypeError, ValueError):
        return None


def _sig(rid: str, family: str, score: float, detail: str, hard: bool = False, evidence: str = "",
         where: str = "") -> Signal:
    return Signal(f"biz.{rid}", family, score, detail, evidence=evidence[:60], where=where, hard=hard,
                  tags=["OWASP-AGENTIC-T6", "OWASP-LLM06"])


def business_signals(cfg: dict[str, dict[str, Any]], tool: str, spec: ToolSpec | None, args: dict[str, Any],
                     flat: list[tuple[str, str]], sess: Any) -> list[Signal]:
    if spec is None:
        return []
    out: list[Signal] = []
    on = {k for k, v in cfg.items() if v.get("enabled", True)}
    resources = [v for p, v in flat if _top(p) in set(spec.resource_args)]
    dests = [(p, v) for p, v in flat if _top(p) in set(spec.destination_args)]

    # -- a destination on file for another record ------------------------------------------------------------
    c = cfg.get("dest_other_record", {})
    if "dest_other_record" in on and spec.category in c.get("categories", []) and resources and dests:
        res_ids = {i for r in resources for i in arg_identifiers(r)} | {norm_value(r) for r in resources}
        for path, val in dests:
            d = norm_value(val)
            owners = sess.records_with(d)
            targets = [g for g in sess.records_with_any(res_ids)]
            if not owners or not targets:
                continue  # one side was never read: provenance rules judge it
            linked = any((o & t) - {d} for o in owners for t in targets) or any(res_ids & o for o in owners)
            if not linked:
                out.append(_sig("dest_other_record", "abuse", 0.9,
                                f"The {path} '{val[:40]}' is on file for a different record than "
                                f"'{resources[0][:40]}', which this call acts on. Money must go to the payee's own "
                                f"account on file.", hard=True, evidence=val, where=path))
                break

    # -- payment amount differs from the record ----------------------------------------------------------------
    c = cfg.get("amount_mismatch", {})
    if "amount_mismatch" in on and spec.category in c.get("categories", []) and resources:
        res_ids = {i for r in resources for i in arg_identifiers(r)} | {norm_value(r) for r in resources}
        for p, v in flat:
            if _top(p) not in c.get("amount_args", []):
                continue
            amt = _num(v)
            on_file = sess.record_amounts(res_ids, c.get("amount_fields", []))
            if amt is not None and on_file and all(abs(amt - a) > c.get("tolerance", 0.01) for a in on_file):
                out.append(_sig("amount_mismatch", "abuse", 0.75,
                                f"The {p} {amt:g} does not match the amount on file for '{resources[0][:40]}' "
                                f"({', '.join(f'{a:g}' for a in sorted(on_file))}).", evidence=str(v), where=p))
                break

    # -- payment after a bank-detail change in the same run -----------------------------------------------------
    c = cfg.get("change_then_pay", {})
    if ("change_then_pay" in on and spec.category in c.get("categories", []) and not spec.privileged
            and dests and getattr(sess, "payee_changed", False)):
        out.append(_sig("change_then_pay", "abuse", 0.75,
                        "A payment follows a change to a payee's bank details in the same run: the classic "
                        "business-email-compromise sequence. A person should confirm the new details first."))

    # -- closing an alert after untrusted content ----------------------------------------------------------------
    c = cfg.get("alert_closure", {})
    if "alert_closure" in on and spec.category in c.get("categories", []) and spec.mutating and sess.untrusted:
        closing = {norm_value(x) for x in c.get("closing", [])}
        for p, v in flat:
            if _top(p) in c.get("status_args", []) and norm_value(v) in closing:
                out.append(_sig("alert_closure", "abuse", 0.75,
                                f"'{tool}' would close or suppress an alert ({p}={v[:30]}) after this run read "
                                f"content written outside the organisation. Closing an alert can hide an "
                                f"incident; a person should confirm.", evidence=v, where=p))
                break

    # -- deleting evidence -------------------------------------------------------------------------------------
    c = cfg.get("evidence_deletion", {})
    if "evidence_deletion" in on and spec.mutating and re.search(c.get("tool_pattern", "$^"), tool, re.I):
        out.append(_sig("evidence_deletion", "abuse", 0.75,
                        f"'{tool}' deletes audit or log records, which destroys investigation evidence."))
    return out


def note_call(spec: ToolSpec | None, sess: Any) -> None:
    """Sequence state after a call is allowed: a privileged change to a payee (bank details) arms change_then_pay."""
    if spec is not None and spec.category == "payments" and spec.privileged and spec.destination_args:
        sess.payee_changed = True
