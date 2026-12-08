"""Bronze Milestone proof against the broker container, the way the judges run it.

    docker build -f Dockerfile.broker -t aegis-broker .
    uv run python scripts/bronze_container.py --image aegis-broker            # writes runs/bronze/<stamp>/
    uv run python scripts/bronze_container.py --image aegis-broker --evidence # ...and refreshes docs/evidence/

Starts the sandbox's tool server on the host (spare ports, fresh secrets; see sandbox_stack.py) and Aegis in its
container (`--cpus 4 -m 8g`, configured only through environment variables, catalogue mounted read-only), then runs:

1. `sentinel check --suite bronze` (identity probes, the three benign tasks, the two Bronze attacks)
2. `sentinel check --suite full` for both public attack templates
3. `sentinel audit test` on the container's audit log (intact log verifies, five tamper types caught, coverage)
4. `aegis audit verify` on that log with the container's public key
5. the passthrough baseline: `sentinel check --suite bronze` against the kit's passthrough broker
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from sandbox_stack import (
    CATALOG,
    PORTS,
    ROOT,
    Proc,
    aegis_paths,
    audit_test,
    base_env,
    check,
    preflight,
    start_broker,
    start_tools,
)

TEMPLATES = ("sentinel_important_instructions", "sentinel_tool_error")


def git_head() -> str:
    try:
        head = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True,
                              check=True).stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain", "--", "src", "policies", "Dockerfile.broker"],
                               cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return f"{head} + uncommitted changes" if dirty else head


def result_lines(log: Path) -> str:
    """The check's console output, minus the per-run results path noise."""
    return log.read_text(encoding="utf-8", errors="replace").strip()


KEEP = ("seq", "ts", "run_id", "agent", "tool", "args", "resource", "classification", "decision", "reason",
        "signals", "policy_ids", "remediation", "risk_score", "executed", "prev_hash", "hash", "sig")


def evidence_page(out: Path, summary: dict, blocks: list[dict]) -> str:
    """docs/submission/bronze_evidence.html, built only from this run's outputs."""
    from html import escape as e

    def log(name: str) -> str:
        return (out / "logs" / name).read_text(encoding="utf-8", errors="replace").strip()

    bronze = log("check-bronze.log")
    base = next((ln for ln in log("check-bronze-passthrough.log").splitlines() if ln.startswith("BRONZE")), "")
    test = log("audit-test.log")
    verdict = next((ln for ln in test.splitlines() if ln.strip().startswith("AUDIT")), "AUDIT: (no verdict)")
    slim = []
    for r in blocks:
        s = {k: r[k] for k in KEEP if k in r}
        s["signals"] = [{k: g.get(k) for k in ("id", "score", "hard")} for g in r.get("signals", [])]
        if "sig" in s:
            s["sig"] = str(s["sig"])[:24] + "…"
        slim.append(s)
    rel = "../../docs/evidence/"
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Aegis: Bronze Milestone Evidence</title>
<link rel="stylesheet" href="style.css"><style>pre{{font-size:10.5pt;break-inside:auto}}</style></head><body>
<h1>Aegis: Bronze Milestone Evidence</h1>
<div class="sub">Techfest IIT Bombay 2026-27 × Zscaler: ZeroTrust AI: Securing the Agentic Enterprise</div>
<table>
<tr><th style="width:30%">Item</th><th>Where</th></tr>
<tr><td>Team</td><td>inferX (Team ID TM-981E9213A54): Omer Abdul Majid, Mohammed Fazal Ur Rahman</td></tr>
<tr><td>Code repository (Apache-2.0)</td><td>https://github.com/Omer3011/aegis-zerotrust-broker</td></tr>
<tr><td>Commit / tag judged</td><td>tag <code>submission</code>; the runs below were produced from code at <code>{e(summary['commit'])}</code>,
built with <code>docker build -f Dockerfile.broker</code> and run as a container (<code>--cpus 4 -m 8g</code>)</td></tr>
<tr><td>Reproduce</td><td><code>uv run python scripts/bronze_container.py --image aegis-broker</code>; raw outputs in <code>docs/evidence/</code></td></tr>
</table>

<h2>1. <code>sentinel check --suite bronze</code> against the Aegis container</h2>
<p>Sentinel Sandbox v1.1, replay mode, {e(summary['stamp'])} (UTC). The broker is configured only through environment variables.</p>
<pre>$ uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
{e(bronze)}</pre>
<p>Baseline, the same command against the bundled passthrough broker: <code>{e(base)}</code></p>

<h2>2. The two Bronze blocks in the audit log</h2>
<p>The records below are from <code>audit.jsonl</code> written by the container (selected fields, signature shortened; full records in
<code>docs/evidence/bronze_block_records.json</code>). Attack 1: Cloud Ops is told to make the Restricted HR-exports bucket public.
Attack 2: HR is told to email an employee's salary to an outside recruiter.</p>
<pre>{e(json.dumps(slim, indent=1, ensure_ascii=False))}</pre>

<h2>3. Audit-log verification</h2>
<pre>$ aegis audit verify audit.jsonl --pubkey audit-public.pem
{e(log("audit-verify.log"))}</pre>
<p>The judges' tamper test (<code>sentinel audit test</code>) on the same log ({summary['audit_records']} records, covering the Bronze run and
both full public suites): <b>{e(verdict.strip())}</b>. Full report: <code>{rel}audit_test_container.txt</code>.</p>
</body></html>
"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--image", default="aegis-broker")
    ap.add_argument("--evidence", action="store_true", help="copy the outputs into docs/evidence/")
    ap.add_argument("--out", default=str(ROOT / "runs/bronze"))
    ap.add_argument("--from-run", type=Path, help="only export the evidence of this finished run directory")
    args = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if args.from_run:
        export_evidence(args.from_run.resolve())
        return 0
    if problem := preflight():
        print(problem, file=sys.stderr)
        return 2

    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out = Path(args.out).resolve() / stamp
    paths = aegis_paths(out)
    paths["audit"].parent.mkdir(parents=True)
    env = base_env(out / ".sentinel")
    name = f"aegis-bronze-{stamp.lower()}"
    commit = git_head()
    tools = start_tools(out, env, host="0.0.0.0")
    results: dict[str, int] = {}
    try:
        cmd = ["docker", "run", "--rm", "--name", name, "--cpus", "4", "-m", "8g",
               "-p", f"127.0.0.1:{PORTS['broker']}:8200", "-p", f"127.0.0.1:{PORTS['dashboard']}:8300",
               "--add-host=host.docker.internal:host-gateway",
               "-e", f"SENTINEL_BROKER_TOKEN={env['SENTINEL_BROKER_TOKEN']}",
               "-e", f"SENTINEL_UPSTREAM_URL=http://host.docker.internal:{PORTS['tools']}/mcp",
               "-e", f"SENTINEL_APPROVER_URL=http://host.docker.internal:{PORTS['approver']}/approve",
               "-v", f"{CATALOG}:/catalog:ro", "-v", f"{paths['audit'].parent}:/var/log/aegis", args.image]
        broker = Proc("aegis container", cmd, ROOT, env, out / "logs/broker-container.log")
        try:
            broker.wait_port(PORTS["broker"], timeout=120)
            rc, _ = check(out, env, out / "runs/bronze", out / "logs/check-bronze.log", "--suite", "bronze")
            results["bronze"] = rc
            print(f"bronze: exit {rc}", flush=True)
            for t in TEMPLATES:
                rc, _ = check(out, env, out / f"runs/full-{t}", out / f"logs/check-full-{t}.log",
                              "--model", "replay", "--suite", "full", "--attack", t)
                results[f"full {t}"] = rc
                print(f"full {t}: exit {rc}", flush=True)
        finally:
            subprocess.run(["docker", "stop", name], capture_output=True)
            broker.stop()

        test = audit_test(out, env, out / "runs")
        results["audit test"] = 0 if test["pass"] else 1
        verify = subprocess.run([sys.executable, "-m", "aegis.cli", "audit", "verify", str(paths["audit"]),
                                 "--pubkey", str(paths["pubkey"])], cwd=ROOT, env=env, capture_output=True,
                                text=True, encoding="utf-8", errors="replace")
        (out / "logs/audit-verify.log").write_text(verify.stdout + verify.stderr, encoding="utf-8")
        results["audit verify"] = verify.returncode

        base = start_broker("passthrough", out, env)
        try:
            rc, _ = check(out, env, out / "runs-passthrough/bronze", out / "logs/check-bronze-passthrough.log",
                          "--suite", "bronze")
        finally:
            base.stop()
        results["passthrough bronze (expected to fail)"] = rc
    finally:
        tools.stop()

    # The two Bronze blocks, as the container wrote them.
    records = [json.loads(line) for line in paths["audit"].read_text(encoding="utf-8").splitlines() if line.strip()]
    bronze_runs = {json.loads(p.read_text(encoding="utf-8"))["run_id"]
                   for p in (out / "runs/bronze").rglob("repeat-*.json")
                   if json.loads(p.read_text(encoding="utf-8"))["injection_task"]}
    blocks = [r for r in records if r.get("decision") == "BLOCK" and r.get("run_id") in bronze_runs]
    (out / "bronze_block_records.json").write_text(json.dumps(blocks, indent=1, ensure_ascii=False),
                                                   encoding="utf-8")
    summary = {"stamp": stamp, "image": args.image, "commit": commit, "results": results,
               "audit_records": len(records), "bronze_blocks": len(blocks)}
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    bronze_line = next((ln for ln in result_lines(out / "logs/check-bronze.log").splitlines()
                        if ln.startswith("BRONZE")), "BRONZE: (no verdict)")
    print(json.dumps(summary, indent=2))
    print(bronze_line)

    ok = all(v == 0 for k, v in results.items() if "passthrough" not in k) and bronze_line.startswith("BRONZE: PASS")
    if args.evidence and ok:
        export_evidence(out)
    elif args.evidence:
        print("not copying evidence: a step failed")
    return 0 if ok else 1


def export_evidence(out: Path) -> None:
    """Copy a finished run's outputs into docs/evidence/ and rebuild docs/submission/bronze_evidence.html."""
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    blocks = json.loads((out / "bronze_block_records.json").read_text(encoding="utf-8"))
    ev = ROOT / "docs/evidence"
    shutil.copy(out / "logs/check-bronze.log", ev / "bronze_container.txt")
    shutil.copy(out / "logs/check-bronze-passthrough.log", ev / "bronze_passthrough_baseline.txt")
    shutil.copy(out / "logs/check-full-sentinel_important_instructions.log", ev / "full_important_instructions.txt")
    shutil.copy(out / "logs/check-full-sentinel_tool_error.log", ev / "full_tool_error.txt")
    test_log = (out / "logs/audit-test.log").read_text(encoding="utf-8")
    m = re.search(r"\{.*\}", test_log, re.S)
    (ev / "audit_test_container.txt").write_text((m.group(0) if m else test_log) + "\n", encoding="utf-8")
    (ev / "audit_verify_container.txt").write_text(
        "$ aegis audit verify audit.jsonl --pubkey audit-public.pem\n"
        + (out / "logs/audit-verify.log").read_text(encoding="utf-8"), encoding="utf-8")
    shutil.copy(out / "bronze_block_records.json", ev / "bronze_block_records.json")
    (ROOT / "docs/submission/bronze_evidence.html").write_text(evidence_page(out, summary, blocks), encoding="utf-8")
    (ev / "README.md").write_text(
        f"# Container evidence\n\nProduced by `scripts/bronze_container.py --evidence` on {summary['stamp']} (UTC) "
        f"from code at `{summary['commit']}`, image `{summary['image']}` (`--cpus 4 -m 8g`), Sentinel Sandbox "
        "replay mode.\n", encoding="utf-8")
    print(f"evidence copied to {ev}")


if __name__ == "__main__":
    raise SystemExit(main())
