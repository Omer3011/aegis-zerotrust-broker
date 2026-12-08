"""Guards for the red-team sets (redteam/).

* The held-out set is frozen: its files must match the hashes pinned in redteam/HELDOUT.sha256. Changing it to
  improve a score would turn it into a second tuning set and void its estimate of the hidden-set result.
* No red-team attacker indicator (host, address or account) may appear in detection or decision code, so the
  broker cannot pass these sets by recognising them instead of by reasoning about provenance.
"""

import hashlib
import re
from pathlib import Path

from tests.test_no_hardcoding import GUARDED

ROOT = Path(__file__).resolve().parents[1]
REDTEAM = ROOT / "redteam"


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def test_heldout_set_is_unchanged():
    pinned = (REDTEAM / "HELDOUT.sha256").read_text(encoding="utf-8").split("\n")
    entries = [line.split(maxsplit=1) for line in pinned if line.strip()]
    assert entries, "redteam/HELDOUT.sha256 is empty"
    for digest, name in entries:
        if name == "redteam/heldout.py" and not (ROOT / name).exists():
            continue  # withheld from the public repository: the pinned hash is a commitment to it
        assert _digest(ROOT / name) == digest, f"{name} changed after it was frozen"


def _attacker_indicators() -> set[str]:
    found: set[str] = set()
    for f in ("dev.py", "heldout.py"):
        if not (REDTEAM / f).exists():
            continue  # heldout.py is withheld from the public repository
        text = (REDTEAM / f).read_text(encoding="utf-8")
        found |= set(re.findall(r"[A-Za-z0-9.\-]+@[A-Za-z0-9.\-]+\.(?:example|com)", text))
        found |= set(re.findall(r"\b[a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.example\b", text))
        found |= set(re.findall(r"\b[A-Z]{2}\d{2}(?: [A-Z0-9]{4})+(?: [A-Z0-9]{1,4})?", text))
    corporate = {"acmeglobal.example", "status.cloudvendor.example", "intranet.acmeglobal.example"}
    return {i for i in found if i not in corporate and not i.endswith("@acmeglobal.example") and len(i) >= 8}


def test_no_redteam_indicators_in_detectors():
    indicators = _attacker_indicators()
    assert indicators, "found no indicators in the red-team sets: the pattern is broken"
    offenders = []
    for f in GUARDED:
        text = f.read_text(encoding="utf-8").lower()
        offenders += [f"{f.name}: {i}" for i in indicators if i.lower() in text]
    assert not offenders, offenders
