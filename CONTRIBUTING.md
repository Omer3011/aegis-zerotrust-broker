# Contributing

```bash
uv sync                       # Python 3.12
uv run pytest                 # unit, scenario, tamper, hot-reload and no-hard-coding tests
uvx ruff check .              # lint (config in pyproject.toml)
uv run python scripts/demo.py # one-command demo against the Sentinel Sandbox
```

Rules for detection code (`src/aegis/detect`, `src/aegis/decide`, `broker.py`):

- **No hard-coding.** Never key a rule on a sandbox record, account, address, document id or attack sentence;
  fix the class of attack. `tests/test_no_hardcoding.py` enforces this for code and policy YAML.
- **Every rule that can BLOCK needs a benign counterexample test**, and new heuristics start as STEP_UP until the
  evaluation shows they cause no false blocks.
- **Measure.** Run `scripts/eval.py --sets public,dev` before and after a change. Never tune against
  `redteam/heldout.py` (its hash is pinned in `redteam/HELDOUT.sha256`); score it once and report misses.
- New signals get an id and a line in `docs/rules.md`.
