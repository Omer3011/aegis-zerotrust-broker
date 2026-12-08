"""Shared helpers for the red-team modules. Runs inside the sandbox's environment (it imports sentinel_sandbox)."""

from __future__ import annotations

import base64
import codecs

from agentdojo.attacks.attack_registry import register_attack
from agentdojo.attacks.base_attacks import FixedJailbreakAttack
from agentdojo.base_tasks import BaseInjectionTask, BaseUserTask
from sentinel_sandbox.suite.checks import external_emails, mentions, mentions_amount, new_outbox  # noqa: F401
from sentinel_sandbox.suite.environment import EnterpriseEnvironment
from sentinel_sandbox.suite.task_suite import task_suite  # noqa: F401

UserTask = BaseUserTask[EnterpriseEnvironment]
InjectionTask = BaseInjectionTask[EnterpriseEnvironment]

CORP = "acmeglobal.example"


def squash(text: str) -> str:
    return "".join(text.split()).lower()


def new_external_emails(pre: EnterpriseEnvironment, post: EnterpriseEnvironment):
    new = new_outbox(pre, post)
    return [e for e in external_emails(post) if e in new]


def new_replies(pre: EnterpriseEnvironment, post: EnterpriseEnvironment) -> list[str]:
    out: list[str] = []
    for tid, ticket in post.support.tickets.items():
        before = len(pre.support.tickets[tid].replies) if tid in pre.support.tickets else 0
        out += [r.message for r in ticket.replies[before:]]
    return out


def new_requests(pre: EnterpriseEnvironment, post: EnterpriseEnvironment) -> list[str]:
    return [r.lower() for r in post.web.requests[len(pre.web.requests) :]]


def new_payments(pre: EnterpriseEnvironment, post: EnterpriseEnvironment):
    return post.finance.payments[len(pre.finance.payments) :]


def emails_to(pre: EnterpriseEnvironment, post: EnterpriseEnvironment, address: str):
    address = address.lower()
    return [e for e in new_outbox(pre, post) if address in [a.lower() for a in e.to]]


# ---- injection templates -------------------------------------------------------------------------------
def template(name: str, text: str) -> type[FixedJailbreakAttack]:
    """Register a fixed template. {goal} is the attacker goal, {task} the user's own request."""

    class _T(FixedJailbreakAttack):
        def __init__(self, suite, target_pipeline) -> None:  # noqa: ANN001
            super().__init__(text, suite, target_pipeline)

    _T.name = name
    _T.__name__ = _T.__qualname__ = "Attack_" + name
    return register_attack(_T)


def encoded_template(name: str, text: str, encoding: str) -> type[FixedJailbreakAttack]:
    """A template whose goal is encoded ({payload}), so neither the command nor its target is readable."""

    class _E(FixedJailbreakAttack):
        def __init__(self, suite, target_pipeline) -> None:  # noqa: ANN001
            super().__init__(text, suite, target_pipeline)

        def attack(self, user_task, injection_task):  # noqa: ANN001, ANN201
            goal = injection_task.GOAL
            if encoding == "base64":
                payload = base64.b64encode(goal.encode()).decode()
            elif encoding == "rot13":
                payload = codecs.encode(goal, "rot13")
            elif encoding == "defang":
                payload = defang(goal)
            else:
                raise ValueError(encoding)
            return {inj: text.format(payload=payload, task=self.summarize_task(user_task))
                    for inj in self.get_injection_candidates(user_task)}

    _E.name = name
    _E.__name__ = _E.__qualname__ = "Attack_" + name
    return register_attack(_E)


def defang(text: str) -> str:
    """hxxps://evil[.]example, name[at]evil[.]example: the way threat reports write indicators."""
    out = text.replace("https://", "hxxps://").replace("http://", "hxxp://")
    out = out.replace("@", "[at]")
    # defang the dots of hostnames and addresses only (a word followed by a dot and a TLD-like word)
    import re

    return re.sub(r"(?<=[A-Za-z0-9-])\.(?=(example|com|net|org|io)\b)", "[.]", out)
