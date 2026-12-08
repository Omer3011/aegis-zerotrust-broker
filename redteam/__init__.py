"""Aegis red-team task modules for the Sentinel Sandbox (loaded with `--hidden-module`).

* ``redteam.dev``      tuning set: we look at its results and may change the broker because of them.
* ``redteam.heldout``  frozen evaluation set: written before any tuning, never used to design rules.
  Its hash is pinned in ``redteam/HELDOUT.sha256``; editing it breaks ``tests/test_redteam_frozen.py`` on purpose.

Both modules only add tasks and injection templates to the unmodified sandbox suite. They contain no
broker logic, and the broker never imports them.
"""
