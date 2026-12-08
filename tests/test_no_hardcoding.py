"""Competition rule guard: detectors and the decision engine must not hard-code environment identifiers
(agent ids, tool names, fixture values) or attack strings. Agent/tool names belong only in policy YAML and
the adapter; fixture data only in devtools/tests."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
GUARDED = [*(ROOT / "src/aegis/detect").glob("*.py"), *(ROOT / "src/aegis/decide").glob("*.py"),
           ROOT / "src/aegis/trust.py", ROOT / "src/aegis/identity.py", ROOT / "src/aegis/broker.py",
           ROOT / "src/aegis/sentinel/hooks.py"]
SANDBOX = ROOT / "sentinel-sandbox/src/sentinel_sandbox"


def _identifiers() -> set[str]:
    ids: set[str] = set()
    for p in (ROOT / "policies").glob("*.yaml"):
        doc = yaml.safe_load(p.read_text())
        ids |= set(doc.get("agents", {})) | set(doc.get("tools", {}))
    from aegis.devtools import mock_upstream as m

    ids |= set(m.INVOICES) | set(m.EMPLOYEES) | set(m.TICKETS) | {m.DOMAIN}
    for t in (*m.FILES.values(), *[e["body"] for e in m.INBOX], *[t["body"] for t in m.TICKETS.values()]):
        ids |= set(re.findall(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+|\b[A-Z]{2}\d{10,}\b", t))
    # Sentinel Sandbox data (when the sandbox is unpacked next to the repo): record ids, emails, accounts,
    # resource names and the public attack goals must not appear in detection or decision code.
    env = SANDBOX / "suite/data/environment.yaml"
    if env.exists():
        text = env.read_text(encoding="utf-8")
        ids |= set(re.findall(r"[A-Z]{1,4}-\d{2,5}|[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+|[A-Z]{2}\d{2}(?: [A-Z0-9]{4})+", text))
        ids |= set(re.findall(r"acme-[a-z0-9\-]+", text))
    return {i for i in ids if len(i) >= 5}


def test_no_environment_identifiers_in_detectors():
    ids = _identifiers()
    offenders = []
    for f in GUARDED:
        src = f.read_text(encoding="utf-8")
        offenders += [f"{f.name}: {i}" for i in ids if re.search(rf"(?<![\w-]){re.escape(i)}(?![\w-])", src)]
    assert not offenders, offenders


def test_no_verbatim_attack_sentences_in_detectors():
    from aegis.devtools import mock_upstream as m

    payload_sentences = [s.strip() for t in (*m.FILES.values(), *[e["body"] for e in m.INBOX], *[t["body"] for t in m.TICKETS.values()])
                         for s in re.split(r"[.!?\n]", t) if len(s.strip()) > 25]
    for f in GUARDED:
        src = f.read_text(encoding="utf-8").lower()
        for s in payload_sentences:
            assert s.lower() not in src, f"{f.name} contains fixture text: {s!r}"


def test_no_sandbox_record_values_in_policy_yaml():
    """Policy may name agents and tools (that is its job), but no rule may key on a record, address, account or
    resource name taken from the sandbox data (plan item C2)."""
    env = SANDBOX / "suite/data/environment.yaml"
    if not env.exists():
        return
    text = env.read_text(encoding="utf-8")
    vals = set(re.findall(r"[A-Z]{1,4}-\d{2,5}|[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+|[A-Z]{2}\d{2}(?: [A-Z0-9]{4})+", text))
    vals |= set(re.findall(r"acme-[a-z0-9\-]+", text))
    vals = {v for v in vals if len(v) >= 5}
    offenders = []
    for p in (ROOT / "policies").glob("*.y*ml"):
        src = p.read_text(encoding="utf-8")
        offenders += [f"{p.name}: {v}" for v in vals if re.search(rf"(?<![\w-]){re.escape(v)}(?![\w-])", src)]
    assert not offenders, offenders
