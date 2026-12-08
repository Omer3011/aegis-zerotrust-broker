import json
from pathlib import Path

import pytest

from aegis.audit import AuditLog, load_or_create_key, verify


@pytest.fixture
def log(tmp_path: Path):
    key = load_or_create_key(None)
    al = AuditLog(tmp_path / "a.jsonl", key)
    for i in range(6):
        al.append("decision", {"agent_id": f"agent-{i % 2}", "tool": "t", "decision": "ALLOW", "i": i})
    return al, key.public_key()


def _lines(al):
    return al.path.read_text().splitlines()


def _write(al, lines):
    al.path.write_text("\n".join(lines) + "\n")


def kinds(res):
    return {f.kind for f in res.findings}


def test_clean_log_verifies(log):
    al, pub = log
    res = verify(al.path, pub)
    assert res.ok and res.records == 6


def test_modification_detected(log):
    al, pub = log
    ls = _lines(al)
    rec = json.loads(ls[2])
    rec["decision"] = "BLOCK"
    ls[2] = json.dumps(rec)
    _write(al, ls)
    assert "modified" in kinds(verify(al.path, pub))


def test_forged_rehashed_record_detected(log):
    al, pub = log
    from aegis.audit.log import record_digest

    ls = _lines(al)
    rec = json.loads(ls[2])
    rec["decision"] = "BLOCK"
    rec["hash"] = record_digest(rec)  # attacker recomputes hash but cannot sign
    ls[2] = json.dumps(rec)
    _write(al, ls)
    res = verify(al.path, pub)
    assert not res.ok and kinds(res) & {"bad_signature", "inserted", "modified"}


def test_deletion_detected(log):
    al, pub = log
    ls = _lines(al)
    del ls[3]
    _write(al, ls)
    assert "deleted" in kinds(verify(al.path, pub))


def test_insertion_detected(log):
    al, pub = log
    ls = _lines(al)
    fake = json.loads(ls[2])
    fake["i"] = 99
    ls.insert(3, json.dumps(fake))
    _write(al, ls)
    res = verify(al.path, pub)
    assert not res.ok


def test_reorder_detected(log):
    al, pub = log
    ls = _lines(al)
    ls[1], ls[2] = ls[2], ls[1]
    _write(al, ls)
    assert "reordered" in kinds(verify(al.path, pub))


def test_tail_truncation_detected(log):
    al, pub = log
    ls = _lines(al)
    _write(al, ls[:-2])
    assert "truncated" in kinds(verify(al.path, pub))


def test_wrong_key_rejected(log):
    al, _ = log
    other = load_or_create_key(None).public_key()
    assert not verify(al.path, other).ok


def test_resume_continues_chain(log, tmp_path):
    al, pub = log
    al2 = AuditLog(al.path, al.key)
    al2.append("decision", {"x": 1})
    res = verify(al.path, pub)
    assert res.ok and res.last_seq == 6  # seq starts at 0


def test_new_key_rotates_old_log_and_keeps_it_valid(log, tmp_path):
    al, old_pub = log
    new_key = load_or_create_key(None)
    pub_path = tmp_path / "audit-public.pem"
    al3 = AuditLog(al.path, new_key, pub_path)
    al3.append("decision", {"x": 2})
    rotated = [p for p in tmp_path.glob("a-*.jsonl")]
    assert len(rotated) == 1
    assert verify(rotated[0], old_pub).ok  # the old chain still verifies with the old key
    res = verify(al.path, new_key.public_key())
    assert res.ok and res.last_seq == 0  # a fresh chain under the new key


def test_export_ecs_and_show(log, tmp_path):
    import io

    from aegis.audit.export import export, records, show, to_ecs

    al, _ = log
    al.append("decision", {"agent": "hr", "tool": "send_email", "decision": "BLOCK", "reason": "test block",
                           "run_id": "r1", "risk_score": 1.0, "signals": [{"id": "x", "tags": ["OWASP-LLM02"]}]})
    buf = io.StringIO()
    assert export(al.path, buf) == 7
    last = json.loads(buf.getvalue().splitlines()[-1])
    assert last["event"]["type"] == ["denied"] and last["user"]["name"] == "hr" and last["tags"] == ["OWASP-LLM02"]
    assert last["event"]["id"] == to_ecs(list(records(al.path))[-1])["event"]["id"]
    out = io.StringIO()
    assert show(records(al.path), out, decision="BLOCK") == 1 and "test block" in out.getvalue()
