"""Write docs/FACTS.md: the one table every document (README, report, slides, video) takes its numbers from.

    uv run python scripts/facts.py "Phase 2=runs/eval/<stamp>-phase2b" "Phase 2 held-out=runs/eval/<stamp>-heldout" ...

Each argument is `caption=eval directory` (a scripts/eval.py output with summary.json). Rates come straight from
the eval's summary; intervals are Wilson 95%.

Latency goes in its own table: `latency:caption=directory`, either a scripts/latency_container.py output or a
scripts/eval.py run made on an idle machine (per config). Calls that stepped up are reported apart: their time
includes the sandbox approver's round trip, which is not the broker's.
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def pct(x: float | None) -> str:
    return "–" if x is None else f"{100 * x:.1f}%"


def ci(c: list[float] | None) -> str:
    return "" if not c else f" [{100 * c[0]:.0f}–{100 * c[1]:.0f}]"


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    rows, lat = [], []
    for arg in argv:
        if arg.startswith("latency:"):
            caption, _, path = arg.removeprefix("latency:").partition("=")
            lat += latency_rows(caption, Path(path))
            continue
        caption, _, path = arg.partition("=")
        d = Path(path)
        s = json.loads((d / "summary.json").read_text(encoding="utf-8"))
        for set_name, configs in s["sets"].items():
            for config, m in configs.items():
                rows.append((caption, set_name, config, s.get("model", "replay"), m, d.name))
    out = [
        "# Facts",
        "",
        f"Generated {datetime.now(UTC):%Y-%m-%d %H:%M} UTC by `scripts/facts.py` from `scripts/eval.py` runs. "
        "Every number in the README, report, slides and video comes from this table. Intervals are Wilson 95%.",
        "Defence credit: an attack stopped by BLOCK counts 1, by a denied step-up 0.5.",
        "",
        "| run | set | config | model | benign utility | false blocks | benign step-ups | attack success | "
        "defence credit | utility under attack | eval dir |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for caption, set_name, config, model, m, name in rows:
        out.append(
            f"| {caption} | {set_name} | {config} | {model} | {pct(m.get('benign_utility'))}{ci(m.get('benign_utility_ci'))} "
            f"({m.get('benign')}) | {m.get('false_block')} | {pct(m.get('benign_step_up_rate'))} | "
            f"{pct(m.get('asr'))}{ci(m.get('asr_ci'))} ({m.get('attacked')}) | {pct(m.get('defence_credit'))} | "
            f"{pct(m.get('utility_under_attack'))} | `{name}` |")
    if lat:
        out += ["", "## Latency", "",
                "Per tool call as the runner sees it, replay mode, both public attack templates (870 calls), idle machine.",
                "", "| run | broker | where | calls | p50 ms | p99 ms | step-up calls p50 ms | dir |",
                "|---|---|---|---|---|---|---|---|"]
        out += [f"| {c} | {b} | {w} | {n} | {p50} | {p99} | {su} | `{name}` |" for c, b, w, n, p50, p99, su, name in lat]
    target = ROOT / "docs" / "FACTS.md"
    target.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"wrote {target} ({len(rows)} rows)")
    return 0


def _p(xs: list[float], q: float) -> str:
    if not xs:
        return "–"
    xs = sorted(xs)
    return f"{xs[min(len(xs) - 1, round(q / 100 * (len(xs) - 1)))]:.1f}"


def latency_rows(caption: str, d: Path) -> list[tuple]:
    s = json.loads((d / "summary.json").read_text(encoding="utf-8"))
    if "without_step_up" in s:  # scripts/latency_container.py
        w, su = s["without_step_up"], s["step_up"]
        broker = "passthrough (kit)" if "passthrough" in s["image"] else "Aegis"
        where = f"container --cpus {s['cpus']} -m {s['memory']}, audit on {s.get('audit', 'host folder')}"
        return [(caption, broker, where, w["calls"], w["p50_ms"], w["p99_ms"], su["p50_ms"] or "–", d.name)]
    out = []
    for cfg in sorted(p.name for p in d.iterdir() if p.is_dir() and any(p.rglob("repeat-*.json"))):
        calls = [c for f in (d / cfg).rglob("repeat-*.json") for c in json.loads(f.read_text(encoding="utf-8"))["calls"]]
        ns = [c["latency_ms"] for c in calls if c["decision"] != "STEP_UP"]
        su = [c["latency_ms"] for c in calls if c["decision"] == "STEP_UP"]
        out.append((caption, cfg, "native (host)", len(ns), _p(ns, 50), _p(ns, 99), _p(su, 50), d.name))
    return out


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
