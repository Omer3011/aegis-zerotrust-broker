"""Adaptive Trust: a per-agent behavioural trust score in [0, 1].

* Starts at ``initial`` (default 0.8).
* Drops on risky outcomes (hard block > block > step-up > risky monitor), proportionally to risk.
* Recovers slowly on clean calls and with time since the last incident (forgiveness, so one false positive
  doesn't cripple an agent).
* Feeds back into decisions: lower trust lowers the risk thresholds; below ``quarantine`` every
  mutating / outbound / privileged action needs human approval.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


@dataclass
class AgentTrust:
    score: float
    last_incident: float = 0.0
    last_update: float = field(default_factory=time.time)
    incidents: int = 0


class TrustManager:
    def __init__(self, initial: float = 0.8, recovery_per_clean: float = 0.01, recovery_per_min: float = 0.02,
                 quarantine: float = 0.3, ceiling: float = 0.95):
        self.initial, self.rec, self.rec_min = initial, recovery_per_clean, recovery_per_min
        self.quarantine_level, self.ceiling = quarantine, ceiling
        self._d: dict[str, AgentTrust] = {}
        self._lock = threading.Lock()

    def _get(self, agent: str) -> AgentTrust:
        t = self._d.get(agent)
        if t is None:
            t = self._d[agent] = AgentTrust(self.initial)
        # time-based forgiveness
        now = time.time()
        mins = (now - max(t.last_update, t.last_incident)) / 60
        if mins > 0 and t.score < self.initial:
            t.score = min(self.initial, t.score + self.rec_min * mins)
        t.last_update = now
        return t

    def score(self, agent: str) -> float:
        with self._lock:
            return round(self._get(agent).score, 3)

    def quarantined(self, agent: str) -> bool:
        return self.score(agent) < self.quarantine_level

    def threshold_factor(self, agent: str) -> float:
        """Multiplier for decision thresholds: 1.0 at the initial trust, down to ~0.7 for distrusted agents."""
        s = self.score(agent)
        return max(0.65, min(1.1, 0.6 + 0.5 * s))

    def update(self, agent: str, outcome: str, risk: float, hard: bool) -> tuple[float, float]:
        with self._lock:
            t = self._get(agent)
            before = t.score
            # Calibrated so one block never quarantines an agent (false-block tolerance), while a short
            # burst of attacks (3-4 blocks) does.
            if outcome == "BLOCK":
                delta = -(0.12 if hard else 0.06) - 0.05 * risk
            elif outcome == "STEP_UP":
                delta = -0.01 - 0.02 * risk
            elif outcome == "ALLOW_WITH_MONITORING" and risk >= 0.25:
                delta = -0.02 * risk
            else:
                delta = self.rec if t.score < self.ceiling else 0.0
            if delta < 0:
                t.incidents += 1
                t.last_incident = time.time()
            t.score = max(0.0, min(self.ceiling, t.score + delta))
            return round(before, 3), round(t.score, 3)

    def reset(self, agent: str) -> None:
        with self._lock:
            self._d.pop(agent, None)

    def snapshot(self) -> dict[str, dict]:
        with self._lock:
            return {a: {"score": round(self._get(a).score, 3), "incidents": t.incidents} for a, t in list(self._d.items())}
