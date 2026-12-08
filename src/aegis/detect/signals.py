from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Literal

Family = Literal["identity", "policy", "injection", "indirect_injection", "exfiltration", "abuse",
                 "escalation", "toolpin", "anomaly"]


@dataclass
class Signal:
    id: str  # stable signal id, e.g. "inj.override"
    family: Family
    score: float  # 0..1 confidence/severity
    detail: str  # plain-language description
    evidence: str = ""  # short redacted snippet
    hard: bool = False  # sufficient on its own to BLOCK
    where: str = ""  # arg name / "output"
    tags: list[str] = field(default_factory=list)  # taxonomy ids (OWASP/ATLAS)

    def to_dict(self) -> dict:
        return asdict(self)


def snippet(text: str, start: int, end: int, pad: int = 24) -> str:
    s = max(0, start - pad)
    e = min(len(text), end + pad)
    out = text[s:e].replace("\n", " ")
    return ("…" if s else "") + out[:160] + ("…" if e < len(text) else "")
