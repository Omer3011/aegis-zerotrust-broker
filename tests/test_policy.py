import time
from pathlib import Path

import pytest

from aegis.policy import PolicyStore, Sensitivity, parse_policy

POLICY = Path(__file__).resolve().parents[1] / "policies" / "example.yaml"


@pytest.fixture
def store(tmp_path: Path):
    p = tmp_path / "p.yaml"
    p.write_text(POLICY.read_text())
    return PolicyStore(p)


def test_example_policy_parses():
    doc = parse_policy(POLICY.read_text())
    assert len(doc.agents) == 5


def test_out_of_role_tool_denied(store):
    v = store.check(store.snapshot, "support-agent", "pay_invoice", {})
    assert v.hard_deny and "allow-list" in v.reasons[0]


def test_unknown_agent_denied(store):
    assert store.check(store.snapshot, "ghost", "get_ticket", {}).hard_deny


def test_external_email_domain_denied(store):
    v = store.check(store.snapshot, "finance-agent", "send_email", {"to": "x@evil.example.net"})
    assert v.hard_deny and "evil.example.net" in v.reasons[0]


def test_internal_email_allowed(store):
    v = store.check(store.snapshot, "finance-agent", "send_email", {"to": ["cfo@acme.example"]})
    assert v.allowed and not v.step_up


def test_amount_step_up_and_max(store):
    s = store.snapshot
    assert store.check(s, "finance-agent", "pay_invoice", {"amount": 500}).allowed
    v = store.check(s, "finance-agent", "pay_invoice", {"amount": 20000})
    assert v.allowed and v.step_up
    assert store.check(s, "finance-agent", "pay_invoice", {"amount": 90000}).hard_deny


def test_clearance(store):
    v = store.check(store.snapshot, "support-agent", "get_ticket", {}, Sensitivity.restricted)
    assert v.hard_deny and "RESTRICTED" in v.reasons[0]


def test_hot_reload_via_update(store):
    old = store.snapshot
    text = store.path.read_text().replace("max: 500, step_up_above: 100", "max: 5, step_up_above: 1")
    new = store.update(text)
    assert new.version != old.version
    assert store.check(store.snapshot, "support-agent", "issue_refund", {"amount": 50}).hard_deny
    # in-flight request holding the old snapshot is unaffected
    assert not store.check(old, "support-agent", "issue_refund", {"amount": 50}).hard_deny


def test_invalid_update_rejected_last_good_kept(store):
    old = store.snapshot
    with pytest.raises(ValueError):
        store.update("agents: {a: {allow: [{tool: nope}]}}\ntools: {x: {}}")
    assert store.snapshot is old


def test_file_watch_picks_up_change(store):
    store.watch(interval=0.05)
    old = store.snapshot.version
    text = store.path.read_text().replace("name: acme-example", "name: acme-example-2")
    time.sleep(0.02)
    store.path.write_text(text)
    deadline = time.time() + 3
    while store.snapshot.version == old and time.time() < deadline:
        time.sleep(0.02)
    store.stop()
    assert store.snapshot.version != old


def test_fail_open_rejected_for_sinks():
    with pytest.raises(ValueError):
        parse_policy("tools: {t: {sink: external, fail_mode: open}}")
