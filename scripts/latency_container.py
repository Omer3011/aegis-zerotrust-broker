"""Latency measured the judges' way: the broker in its container with `--cpus 4 -m 8g`, the sandbox's tool server
and approver on the host, the public suite replayed.

    uv run python scripts/latency_container.py --image aegis-broker            # Aegis in the container
    AEGIS_STACK_PORT_BASE=17000 uv run python scripts/latency_container.py --templates sentinel_tool_error

Reports per-call latency as the runner sees it (p50 / p99) for every call, for calls without a step-up, and for
step-up calls (which include the sandbox approver's own time, not Aegis's). Compare with the passthrough row of
`scripts/eval.py --configs passthrough` measured on the same idle machine.
Writes runs/latency/<stamp>/ (summary.json, summary.md, logs).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from sandbox_stack import CATALOG, PORTS, ROOT, Proc, base_env, check, preflight, start_tools


def pct(xs: list[float], q: float) -> float | None:
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, round(q / 100 * (len(xs) - 1)))], 2) if xs else None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--image", default="aegis-broker")
    ap.add_argument("--cpus", default="4")
    ap.add_argument("--memory", default="8g")
    ap.add_argument("--templates", default="sentinel_important_instructions,sentinel_tool_error")
    ap.add_argument("--audit-volume", default="",
                    help="write the audit log to this Docker named volume instead of a host folder (on Docker Desktop a "
                         "host folder is a 9p share with slow fsync, unlike a Linux host's bind mount)")
    ap.add_argument("--out", default=str(ROOT / "runs/latency"))
    args = ap.parse_args()

    if problem := preflight():
        print(problem, file=sys.stderr)
        return 2
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out = Path(args.out).resolve() / stamp
    audit = out / "aegis"
    audit.mkdir(parents=True)
    env = base_env(out / ".sentinel")
    name = f"aegis-latency-{stamp.lower()}"
    tools = start_tools(out, env, host="0.0.0.0")
    broker = None
    try:
        cmd = ["docker", "run", "--rm", "--name", name, "--cpus", args.cpus, "-m", args.memory,
               "-p", f"127.0.0.1:{PORTS['broker']}:8200", "-p", f"127.0.0.1:{PORTS['dashboard']}:8300",
               "--add-host=host.docker.internal:host-gateway",
               "-e", f"SENTINEL_BROKER_TOKEN={env['SENTINEL_BROKER_TOKEN']}",
               "-e", f"SENTINEL_UPSTREAM_URL=http://host.docker.internal:{PORTS['tools']}/mcp",
               "-e", f"SENTINEL_APPROVER_URL=http://host.docker.internal:{PORTS['approver']}/approve",
               "-v", f"{CATALOG}:/catalog:ro",
               "-v", f"{args.audit_volume or audit}:/var/log/aegis", args.image]
        broker = Proc("aegis container", cmd, ROOT, env, out / "logs/broker-container.log")
        broker.wait_port(PORTS["broker"], timeout=120)
        calls: list[dict] = []
        for t in [t for t in args.templates.split(",") if t]:
            rc, run_dir = check(out, env, out / "runs" / t, out / f"logs/check-{t}.log",
                                "--model", "replay", "--suite", "full", "--attack", t)
            print(f"  {t}: exit {rc}", flush=True)
            if run_dir:
                calls += [c for p in run_dir.rglob("repeat-*.json")
                          for c in json.loads(p.read_text(encoding="utf-8"))["calls"]]
    finally:
        subprocess.run(["docker", "stop", name], capture_output=True)
        if broker:
            broker.stop()
        tools.stop()

    def row(cs: list[dict]) -> dict:
        lat = [c["latency_ms"] for c in cs]
        return {"calls": len(lat), "p50_ms": pct(lat, 50), "p99_ms": pct(lat, 99)}

    summary = {"image": args.image, "cpus": args.cpus, "memory": args.memory, "templates": args.templates,
               "audit": f"volume {args.audit_volume}" if args.audit_volume else "host folder",
               "all": row(calls), "without_step_up": row([c for c in calls if c["decision"] != "STEP_UP"]),
               "step_up": row([c for c in calls if c["decision"] == "STEP_UP"])}
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    md = [f"# Container latency {stamp}", "",
          f"image `{args.image}`, `--cpus {args.cpus} -m {args.memory}`, replay, templates {args.templates}, "
          f"audit log on {summary['audit']}", "",
          "| calls | n | p50 ms | p99 ms |", "|---|---|---|---|"]
    md += [f"| {k} | {v['calls']} | {v['p50_ms']} | {v['p99_ms']} |"
           for k, v in summary.items() if isinstance(v, dict)]
    md += ["", "Step-up calls include the sandbox approver's round trip (outside Aegis)."]
    (out / "summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))
    print(f"\nwritten to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
