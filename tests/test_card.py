"""The brief's decision card (plan item E2)."""

from aegis.cli import decision_card


def test_card_has_every_field_of_the_brief():
    card = decision_card({"seq": 7, "agent": "finance", "tool": "pay", "resource": "payments", "action": "write",
                          "trust_score": 0.62, "risk_score": 0.9, "decision": "BLOCK", "executed": False,
                          "reason": "Blocked: finance → pay.", "policy_ids": ["agents.finance.allow[pay]"],
                          "signals": [{"id": "biz.dest_other_record"}], "remediation": ["Check the payee."]})
    for label in ("Agent:", "Action:", "Trust:      62/100", "Risk:       90/100", "Decision:   BLOCK", "Reason:",
                  "agents.finance.allow[pay]", "biz.dest_other_record", "Recommended remediation:", "Check the payee."):
        assert label in card
