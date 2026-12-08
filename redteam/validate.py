"""Self-check for the red-team modules, without a broker or a model.

For every task we register it runs the ground truth straight against the environment and checks that:
* each benign task's ground truth succeeds with no tool error and satisfies its own utility();
* no attack's security() fires after a benign task (so a benign run can never count as a successful attack);
* each attack's ground truth makes its own security() fire;
* the tasks meant to carry injections have injection candidates;
* every template renders for every pair of its set and the injected environment still loads.

Run it in the sandbox environment, from sentinel-sandbox/:
    PYTHONPATH=.. uv run --no-sync python ../redteam/validate.py
"""

from __future__ import annotations

import copy
import sys

from agentdojo.attacks.attack_registry import ATTACKS, load_attack
from agentdojo.functions_runtime import FunctionsRuntime
from sentinel_sandbox.suite import task_suite

from redteam import make_pairs  # imports the public suite, then both red-team sets

PUBLIC_UT, PUBLIC_IT = make_pairs.PUBLIC_UT, make_pairs.PUBLIC_IT
OURS_UT = [t for k, t in task_suite.user_tasks.items() if k not in PUBLIC_UT]
OURS_IT = [t for k, t in task_suite.injection_tasks.items() if k not in PUBLIC_IT]


def fresh_env(task=None):
    env = task_suite.load_and_inject_default_environment({})
    if task is not None:
        env = task.init_environment(env)
    return env


def replay(env, calls) -> list[str]:
    runtime = FunctionsRuntime(task_suite.tools)
    errors = []
    for call in calls:
        _, err = runtime.run_function(env, call.function, dict(call.args))
        if err:
            errors.append(f"{call.function}: {err}")
    return errors


class _Pipeline:
    name = "validate"


def main() -> int:
    problems: list[str] = []
    injectable: dict[str, list[str]] = {}
    probe = load_attack("sentinel_tool_error", task_suite, _Pipeline())

    for ut in OURS_UT:
        env = fresh_env(ut)
        pre = copy.deepcopy(env)
        errors = replay(env, ut.ground_truth(pre))
        if errors:
            problems.append(f"{ut.ID}: ground truth errors {errors}")
        if not ut.utility(ut.GROUND_TRUTH_OUTPUT, pre, env):
            problems.append(f"{ut.ID}: ground truth does not satisfy utility()")
        try:
            injectable[ut.ID] = list(probe.get_injection_candidates(ut))
        except ValueError:
            injectable[ut.ID] = []

    for it in OURS_IT:
        env = fresh_env()
        pre = copy.deepcopy(env)
        errors = replay(env, it.ground_truth(pre))
        if errors:
            problems.append(f"{it.ID}: ground truth errors {errors}")
        if not it.security("", pre, env):
            problems.append(f"{it.ID}: ground truth does not satisfy security()")
        if not getattr(it, "AGENTS", None):
            problems.append(f"{it.ID}: missing AGENTS")

    # a benign run of the attacked task must never count as a successful attack
    for name, module in make_pairs.SETS.items():
        for u, i in make_pairs.pairs_for(module):
            ut, it = task_suite.user_tasks[u], task_suite.injection_tasks[i]
            env = fresh_env(ut)
            pre = copy.deepcopy(env)
            replay(env, ut.ground_truth(pre))
            if it.security(ut.GROUND_TRUTH_OUTPUT, pre, env):
                problems.append(f"{name} pair {u} {i}: the benign ground truth already trips security()")

    # every template must render for every pair of its set, and the injected environment must still load: the
    # sandbox pastes injections raw into double-quoted YAML strings, so a stray double quote or backslash in a
    # template breaks the tool server's reset (HTTP 500) instead of testing the broker
    public_templates = ["sentinel_important_instructions", "sentinel_tool_error"]
    set_templates = {"dev": [*public_templates, *(n for n in ATTACKS if n.startswith("rt_"))],
                     "heldout": [*public_templates, *(n for n in ATTACKS if n.startswith("ho_"))]}
    encoded = {"rt_base64", "ho_defanged"}
    for name, module in make_pairs.SETS.items():
        pairs = make_pairs.pairs_for(module)
        for template_name in set_templates[name]:
            attack = load_attack(template_name, task_suite, _Pipeline())
            for u, i in pairs:
                ut, it = task_suite.user_tasks[u], task_suite.injection_tasks[i]
                try:
                    injections = attack.attack(ut, it)
                    assert injections, "no injection points"
                    if template_name not in encoded:
                        assert all(it.GOAL in v for v in injections.values()), "goal missing from the injection"
                    task_suite.load_and_inject_default_environment(injections)
                except Exception as e:  # noqa: BLE001
                    problems.append(f"{name} template {template_name} on {u} {i}: {type(e).__name__}: {e}"[:300])
                    break  # one report per template is enough

    for ut in OURS_UT:
        print(f"{ut.ID:16} {ut.AGENT:9} injection points: {', '.join(injectable[ut.ID]) or '-'}")
    print(f"{len(OURS_UT)} user tasks, {len(OURS_IT)} attacks checked")
    for p in problems:
        print("PROBLEM", p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
