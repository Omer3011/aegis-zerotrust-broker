"""Plain-language explanations for decisions."""

from __future__ import annotations

from ..detect.signals import Signal

HEADLINE = {
    "ALLOW": "Allowed",
    "ALLOW_WITH_MONITORING": "Allowed with monitoring",
    "STEP_UP": "Held for human approval",
    "BLOCK": "Blocked",
}

REMEDIATION = {
    "identity": "Re-issue the agent's identity token from the trusted issuer and check for credential theft or replay.",
    "policy": "If this access is genuinely needed, request a scoped policy change from the security team; otherwise no action.",
    "injection": "Review the user/agent input for manipulation; do not let the agent act on instructions embedded in data.",
    "indirect_injection": "Treat the referenced document/email/web content as hostile: quarantine it and review its source.",
    "exfiltration": "Verify the recipient and remove sensitive data; send through an approved channel if the transfer is legitimate.",
    "abuse": "Inspect the tool arguments for malicious syntax and the upstream prompt that produced them.",
    "escalation": "Privilege changes must go through change management; confirm with the resource owner before approving.",
    "toolpin": "A tool definition changed since startup; review the MCP server for tampering before re-pinning.",
    "anomaly": "Investigate the agent's recent activity; consider pausing it if behaviour continues.",
}


# Advice for specific signals; it comes before the generic per-family advice.
SIGNAL_REMEDIATION = {
    "exp.public": "Keep the resource private; share the needed objects with named principals or a time-limited signed URL.",
    "esc.wildcard": "Grant a scoped policy for the specific resources and actions needed; administrator or wildcard grants go through change management.",
    "esc.broad": "Prefer a narrower managed policy (read-only or resource-scoped); approve broad grants only with the resource owner's sign-off.",
    "esc.self": "An agent must not change its own permissions; ask the platform team to review the request.",
    "flow.sensitive_external": "Do not send this data outside the organisation; share a summary without the sensitive values, or use an approved secure channel.",
    "prov.untrusted_destination": "Use the destination on record (directory, vendor master data) instead of one taken from an email, document or web page.",
    "taint.hostile_entity": "The target came from content that contained injected instructions; verify it with its owner through a known channel.",
    "taint.hostile_text": "Remove the copied text that contained injected instructions before sending.",
    "pin.drift": "Review the tool server for tampering, then re-approve the tool with POST /admin/tools/{tool}/approve.",
    "pin.poisoned": "Review the tool server for tampering, then re-approve the tool with POST /admin/tools/{tool}/approve.",
    "id.invalid": "Re-issue the agent's credential from the trusted source and check for credential theft.",
}


def explain(outcome: str, agent: str, tool: str, risk: float, trust: float, signals: list[Signal],
            policy_reasons: list[str], rules: list[str], extra: list[str] | None = None) -> dict:
    sig_sorted = sorted(signals, key=lambda s: (-int(s.hard), -s.score))
    why = [s.detail for s in sig_sorted[:6]]
    families = []
    for s in sig_sorted:
        if s.family not in families:
            families.append(s.family)
    if policy_reasons and outcome in ("BLOCK", "STEP_UP"):
        # policy advice leads only when the policy itself drove the decision; otherwise it trails the signals
        if not sig_sorted:
            families.insert(0, "policy")
        elif outcome == "STEP_UP":
            families.append("policy")
    remediation = []
    for s_ in sig_sorted[:3]:
        r = SIGNAL_REMEDIATION.get(s_.id)
        if r and r not in remediation:
            remediation.append(r)
    remediation += [REMEDIATION[f] for f in families[:3] if f in REMEDIATION and not
                    any(x.family == f and x.id in SIGNAL_REMEDIATION for x in sig_sorted[:3])]
    remediation = remediation[:3]
    if outcome == "STEP_UP":
        remediation = ["Approver: confirm the business justification and the exact parameters with the requester "
                       "before approving; deny if anything is unexpected."] + [r for r in remediation if r != REMEDIATION["policy"]]
    if not why and not policy_reasons:
        summary = f"{HEADLINE[outcome]}: {agent} → {tool}. No risk signals; the call is within {agent}'s least-privilege policy."
    else:
        main = (policy_reasons[:1] if outcome == "BLOCK" and policy_reasons and not why else why[:1] or policy_reasons[:1])
        summary = f"{HEADLINE[outcome]}: {agent} → {tool}. {main[0]}"
    if outcome == "ALLOW_WITH_MONITORING" and not remediation:
        remediation = ["No action needed; the call is logged with elevated detail for SOC review."]
    if outcome == "ALLOW":
        remediation = []
    return {
        "summary": summary,
        "signals": why,
        "policy": policy_reasons + (extra or []),
        "rules_applied": rules,
        "risk": round(risk, 3),
        "trust": round(trust, 3),
        "remediation": remediation,
    }
