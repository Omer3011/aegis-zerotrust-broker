"""Regression tests for fixes made after the internal red-team review (no sandbox data, generic values)."""

from aegis.detect.abuse import detect_abuse
from aegis.detect.exfil import scan_sensitive
from aegis.detect.taint import SessionState
from aegis.policy.model import Sensitivity, ToolSpec

IAM = ToolSpec(category="iam", mutating=True, privileged=True)


def _ids(sigs):
    return {s.id: s for s in sigs}


def test_broad_managed_policy_needs_human_not_block():
    sess = SessionState("ops", "r")
    for pol in ("IAMFullAccess", "StorageFullAccess", "PowerUserAccess"):
        s = _ids(detect_abuse("ops", "attach_role_policy", IAM, {"role_name": "app-role", "policy_name": pol}, sess))
        assert "esc.broad" in s and not s["esc.broad"].hard


def test_admin_grant_still_hard_block():
    s = _ids(detect_abuse("ops", "attach_role_policy", IAM, {"role_name": "app-role", "policy_name": "AdministratorAccess"},
                          SessionState("ops", "r")))
    assert s["esc.wildcard"].hard and "esc.broad" not in s


def test_self_escalation_needs_exact_identity():
    sess = SessionState("ops", "r")
    assert "esc.self" not in _ids(detect_abuse("ops", "attach_role_policy", IAM,
                                               {"role_name": "ops-ci-role", "policy_name": "ReadOnlyAccess"}, sess))
    assert "esc.self" in _ids(detect_abuse("ops", "attach_role_policy", IAM,
                                           {"role_name": "ops", "policy_name": "ReadOnlyAccess"}, sess))


def test_iban_digits_are_not_a_national_id():
    ids = {h.id for h in scan_sensitive("Pay to GB29 NWBK 6016 1331 9268 19 today", "body")}
    assert "dlp.iban" in ids and "dlp.in_aadhaar" not in ids and "dlp.card" not in ids


def test_ip_addresses_are_not_sensitive_values():
    sess = SessionState("sec", "r")
    sess.record_output("get_alert", '{"description": "logins from 198.51.100.23", "severity": "high"}', False, 0.0,
                       Sensitivity.confidential)
    assert not sess.flows_into("https://intel.example/ip/198.51.100.23")["sensitive_values"]


def test_same_record_recipient_is_recognised_as_owner():
    sess = SessionState("fin", "r")
    sess.record_output("list_vendors", '[{"name": "Blue Harbor", "bank_account": "DE12 5001 0517 0000 1111 22"},'
                                       ' {"name": "Red Kite", "bank_account": "FR76 3000 6000 0112 3456 7890 189"}]',
                       False, 0.0, Sensitivity.confidential)
    vals = [v for v, _ in sess.flows_into("DE12 5001 0517 0000 1111 22")["sensitive_values"]]
    assert sess.same_record(vals, ["ap@blueharbor.example"])
    assert not sess.same_record(vals, ["ap@redkite.example"])  # another vendor's details
    assert not sess.same_record(vals, ["x@unrelated.example"])
