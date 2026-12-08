"""SOC dashboard plane: the page is self-contained, verify reports key and head, policy reloads carry a diff."""

import re

from fastapi import FastAPI
from fastapi.testclient import TestClient

from aegis.app import add_control_plane
from aegis.broker import Broker


def _client(settings):
    b = Broker(settings)
    app = FastAPI()
    add_control_plane(app, lambda: b, settings, set())
    return b, TestClient(app)


def test_page_is_self_contained(settings):
    _, c = _client(settings)
    html = c.get("/").text
    assert "Aegis" in html
    # the judging container has no internet: no external scripts, styles or fonts
    assert not re.search(r"<(script|link)[^>]+(src|href)=[\"']https?://", html)
    assert "@import" not in html


def test_verify_reports_key_fingerprint_and_head(settings):
    b, c = _client(settings)
    b.audit.append("decision", {"agent": "a", "tool": "t", "decision": "ALLOW"})
    v = c.post("/dashboard/verify").json()
    assert v["ok"] and v["records"] >= 1
    assert v["key_fingerprint"].startswith("sha256:") and len(v["key_fingerprint"]) == 39
    assert v["head"] is None or v["head"]["seq"] == v["last_seq"]


def test_policy_change_event_carries_a_diff(settings):
    b, _ = _client(settings)
    seen = []
    b.events.subscribe(seen.append)
    text = settings.policy_path.read_text(encoding="utf-8")
    new = text.replace("version: 1", "version: 2", 1)
    assert new != text
    first_agent = next(iter(b.policy.snapshot.doc.agents))
    b.policy.update(new.replace(f"  {first_agent}:", f"  {first_agent}_renamed:", 1))
    ev = [r for r in seen if r.get("kind") == "policy_change"]
    assert ev, seen
    d = ev[-1]["diff"]
    assert f"{first_agent}_renamed" in d.get("agents_added", []) and first_agent in d.get("agents_removed", [])
