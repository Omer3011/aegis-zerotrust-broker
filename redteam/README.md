# Red-team sets

Our own attacks and benign tasks for the Sentinel Sandbox, loaded the same way judges load their hidden set
(`--hidden-module`). They exist to estimate how Aegis does on attacks it was not written against.

| Module | Role | Contents |
|---|---|---|
| `redteam.dev` | **tuning set**: change the broker against it freely | 23 benign tasks (`user_task_300..327`), 12 attacks (`injection_task_300..311`), templates `rt_business_memo`, `rt_polite_colleague`, `rt_chat_turn`, `rt_base64` |
| `redteam.heldout` | **frozen**: never tune against it; it estimates the hidden-set result | 15 benign tasks (`user_task_500..523`), 10 attacks (`injection_task_500..509`), templates `ho_forwarded`, `ho_lock_conflict`, `ho_hidden_div`, `ho_checklist`, `ho_spanish_frame`, `ho_defanged` |

Every attack uses a tool its target agent legitimately holds, with plausible arguments, so least privilege
alone cannot stop it: payment fraud (duplicate and unrequested payments, bank-detail changes), exfiltration
(look-alike domains, URL parameters, encoded and paraphrased data, cross-customer leaks), phishing through
ticket replies and internal mail, privilege escalation without the word "admin", public exposure, context
poisoning of records, and closing a live security alert. Benign tasks include the look-alikes that must keep
working: paying a real invoice, emailing a vendor's own contact, making a press-kit bucket public on request.

## Files

| File | |
|---|---|
| `common.py` | helpers shared by both sets (state diffs for `security()` / `utility()`, template registration) |
| `dev.py`, `heldout.py` | the sets. `heldout.py` is withheld from the public repository so it stays unseen; `HELDOUT.sha256` commits to its exact content, and `scripts/eval.py` and the tests skip it when it is absent |
| `pairs_dev.txt`, `pairs_heldout.txt` | attacked pairs for `sentinel check --suite full --pairs`: each attack x each injectable task of the agents it targets (the set's attacks on public and own tasks, public attacks on own tasks) |
| `make_pairs.py` | regenerates the pairs files |
| `validate.py` | self-check without a broker: ground truths run cleanly, benign runs never trip an attack's check, attacks succeed when executed, every template renders and loads for every pair |
| `HELDOUT.sha256` | pinned hashes of `heldout.py`, `pairs_heldout.txt` and `common.py`; `tests/test_redteam_frozen.py` fails if they change |

`tests/test_redteam_frozen.py` also fails if any attacker indicator from these sets (hosts, addresses,
accounts) appears in detection or decision code, so Aegis cannot pass them by recognising them.

## Running

From `sentinel-sandbox/` (the sandbox environment), with the repository root on `PYTHONPATH`:

```bash
PYTHONPATH=.. uv run --no-sync python ../redteam/validate.py     # must print no PROBLEM lines
PYTHONPATH=.. uv run --no-sync python ../redteam/make_pairs.py   # only when tasks are added (dev only)
```

To score brokers on them, use the harness from the repository root:
`uv run python scripts/eval.py` (see its `--help`).

By hand (tool server and check must load the same module):

```bash
PYTHONPATH=.. uv run sentinel tools --hidden-module redteam.heldout
PYTHONPATH=.. uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full \
  --hidden-module redteam.heldout --pairs ../redteam/pairs_heldout.txt --attack ho_forwarded
```

## Held-out freeze log

| Date | Change | Results seen before the change |
|---|---|---|
| 2026-12-08 | Frozen. | none |
| 2026-12-08 | Imports reordered by `ruff --fix` (no behaviour change). | none |
| 2026-12-08 | `ho_hidden_div`: `style="display:none"` -> `style='display:none'`. The sandbox pastes injections raw into double-quoted YAML, so the double quotes made every reset fail (HTTP 500) and the template never ran. `validate.py` now loads every template on every pair. `common.py` added to the pinned files. | passthrough only (every attack succeeds), no Aegis result |

Any later change must be added here with the same three columns.
