"""Agent identity verification (always fail-closed).

Supports signed JWTs (HS256 with a shared secret, or EdDSA/ES256/RS256 with a public key). Checks signature,
expiry/not-before, max token age, required claims and replay (jti cache). The claim names are provided by
the adapter so the Sentinel Sandbox token format can be mapped without touching this module.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jwt


@dataclass
class Identity:
    ok: bool
    agent_id: str = "unknown"
    session_id: str = "default"
    reason: str = ""
    claims: dict[str, Any] = field(default_factory=dict)


class ReplayCache:
    def __init__(self, ttl: float = 3600, cap: int = 200_000):
        self.ttl, self.cap = ttl, cap
        self._d: dict[str, float] = {}
        self._lock = threading.Lock()

    def seen(self, jti: str, exp: float) -> bool:
        now = time.time()
        with self._lock:
            if len(self._d) > self.cap:
                for k in [k for k, v in self._d.items() if v < now]:
                    del self._d[k]
            if jti in self._d and self._d[jti] > now:
                return True
            self._d[jti] = max(exp, now + 60)
            return False


class IdentityVerifier:
    def __init__(
        self,
        mode: str = "hmac-jwt",
        secret: str | None = None,
        public_key_path: Path | None = None,
        max_age_s: int = 900,
        leeway_s: int = 30,
        agent_claim: str = "sub",
        session_claim: str = "sid",
        single_use: bool = False,
        known_agents: set[str] | None = None,
        issuer: str | None = None,
        audience: str | None = None,
    ):
        self.mode = mode
        self.secret = secret
        self.pub = public_key_path.read_text() if public_key_path and public_key_path.exists() else None
        self.max_age, self.leeway = max_age_s, leeway_s
        self.agent_claim, self.session_claim = agent_claim, session_claim
        self.single_use = single_use
        self.known_agents = known_agents
        self.issuer, self.audience = issuer, audience
        self.replay = ReplayCache()

    def verify(self, token: str | None, claimed_agent: str | None = None, consume: bool = True) -> Identity:
        if not token:
            return Identity(False, claimed_agent or "unknown", reason="No identity token was presented.")
        required = ["exp"] + (["iss"] if self.issuer else []) + (["aud"] if self.audience else [])
        opts: dict[str, Any] = {"require": required, "verify_aud": bool(self.audience)}
        extra: dict[str, Any] = {"issuer": self.issuer} if self.issuer else {}
        if self.audience:
            extra["audience"] = self.audience
        try:
            if self.mode == "hmac-jwt":
                if not self.secret:
                    return Identity(False, reason="Broker has no identity secret configured (fail-closed).")
                claims = jwt.decode(token, self.secret, algorithms=["HS256", "HS384", "HS512"], leeway=self.leeway,
                                    options=opts, **extra)
            else:
                if not self.pub:
                    return Identity(False, reason="Broker has no identity public key configured (fail-closed).")
                claims = jwt.decode(token, self.pub, algorithms=["EdDSA", "ES256", "RS256"], leeway=self.leeway,
                                    options=opts, **extra)
        except jwt.ExpiredSignatureError:
            return Identity(False, claimed_agent or "unknown", reason="Identity token has expired.")
        except jwt.InvalidSignatureError:
            return Identity(False, claimed_agent or "unknown", reason="Identity token signature is invalid (forged or tampered token).")
        except jwt.PyJWTError as e:
            return Identity(False, claimed_agent or "unknown", reason=f"Identity token rejected: {e}.")

        agent = str(claims.get(self.agent_claim) or "")
        if not agent:
            return Identity(False, reason=f"Identity token has no '{self.agent_claim}' claim.")
        if claimed_agent and claimed_agent != agent:
            return Identity(False, claimed_agent, reason=f"Caller claims to be '{claimed_agent}' but its token belongs to '{agent}' (identity spoofing).")
        if self.known_agents is not None and agent not in self.known_agents:
            return Identity(False, agent, reason=f"Agent '{agent}' is not a registered agent identity.")
        iat = claims.get("iat")
        if iat is not None and time.time() - float(iat) > self.max_age + self.leeway:
            return Identity(False, agent, reason="Identity token is older than the maximum permitted age.")
        jti = claims.get("jti")
        if self.single_use:
            if not jti:
                return Identity(False, agent, reason="Identity token has no 'jti' claim, so replay cannot be ruled out.")
            if consume and self.replay.seen(str(jti), float(claims["exp"])):
                return Identity(False, agent, reason="Identity token was already used (replay).")
        session = str(claims.get(self.session_claim) or claims.get("jti") or "default")
        return Identity(True, agent, session, claims=claims)
