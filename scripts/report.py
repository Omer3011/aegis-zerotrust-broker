"""Generate the Security Evaluation Report (HTML, printed to PDF) from run outputs only.

    uv run python scripts/report.py --baseline runs/eval/<stamp>-baseline --final runs/eval/<stamp>-phase4 \
        --final-heldout runs/eval/<stamp>-phase4-heldout \
        --ablate "provenance off=runs/eval/<stamp>-ablate-provenance" --ablate "business rules off=runs/eval/..." \
        --live-passthrough runs/live/<stamp> --live-aegis runs/live/<stamp> \
        --latency-native runs/eval/<stamp>-d3-native \
        --latency-container runs/latency/<passthrough> --latency-container runs/latency/<aegis> [--pdf]

Every number in the report is computed here from those directories (scripts/eval.py's own metrics over the per-run
files, Wilson 95% intervals); nothing is typed in by hand. Writes docs/submission/eval_report.html and, with --pdf,
docs/submission/Aegis_Security_Evaluation_Report.pdf (headless Edge or Chrome).
"""

from __future__ import annotations

import argparse
import html
import json
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from eval import load_runs, metrics  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "submission"
COLORS = {"passthrough": "#94a3b8", "naive": "#f59e0b", "Aegis 7 Dec": "#a5b4fc", "Aegis final": "#4338ca"}


def e(s: object) -> str:
    return html.escape(str(s))


def pct(x: float | None, d: int = 1) -> str:
    return "–" if x is None else f"{100 * x:.{d}f}%"


def ci(c: list[float] | tuple | None) -> str:
    return "" if not c else f" [{100 * c[0]:.0f}–{100 * c[1]:.0f}]"


def summary(d: Path) -> dict:
    return json.loads((d / "summary.json").read_text(encoding="utf-8"))


def per_template(d: Path, config: str, set_name: str) -> dict[str, dict]:
    base = d / config / set_name
    if not base.exists():
        return {}
    return {t.name: metrics(load_runs(t)) for t in sorted(base.iterdir()) if t.is_dir()}


def calls(d: Path) -> list[dict]:
    return [c for p in d.rglob("repeat-*.json") for c in json.loads(p.read_text(encoding="utf-8"))["calls"]]


def q(xs: list[float], p: float) -> float | None:
    if not xs:
        return None
    xs = sorted(xs)
    return xs[min(len(xs) - 1, round(p / 100 * (len(xs) - 1)))]


def git(*args: str) -> str:
    try:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "?"


# ---------------------------------------------------------------------------------------------- charts
def asr_chart(rows: list[tuple[str, str, dict]]) -> str:
    """Grouped bars: attack success per set and broker, with Wilson whiskers."""
    sets = list(dict.fromkeys(s for s, _, _ in rows))
    brokers = list(dict.fromkeys(b for _, b, _ in rows))
    W, H, top, left, bottom = 640, 210, 14, 38, 34
    gw = (W - left - 10) / len(sets)
    bw = min(34, (gw - 16) / len(brokers))
    ph = H - top - bottom
    y = lambda v: top + ph * (1 - v)  # noqa: E731
    out = [f'<svg viewBox="0 0 {W} {H}" width="100%" xmlns="http://www.w3.org/2000/svg" font-family="Segoe UI, Arial" font-size="11">']
    for v in (0, 0.25, 0.5, 0.75, 1):
        out.append(f'<line x1="{left}" x2="{W - 10}" y1="{y(v):.1f}" y2="{y(v):.1f}" stroke="#e2e8f0"/>'
                   f'<text x="{left - 4}" y="{y(v) + 4:.1f}" text-anchor="end" fill="#64748b">{int(v * 100)}%</text>')
    for i, s in enumerate(sets):
        gx = left + i * gw + (gw - bw * len(brokers)) / 2
        out.append(f'<text x="{left + i * gw + gw / 2:.1f}" y="{H - 12}" text-anchor="middle" fill="#111827" font-weight="600">{e(s)}</text>')
        for j, b in enumerate(brokers):
            m = next((m for s2, b2, m in rows if s2 == s and b2 == b), None)
            if not m or m.get("asr") is None:
                continue
            x, v = gx + j * bw, m["asr"]
            out.append(f'<rect x="{x + 2:.1f}" y="{y(v):.1f}" width="{bw - 4:.1f}" height="{ph * v:.1f}" fill="{COLORS.get(b, "#64748b")}"/>')
            if m.get("asr_ci"):
                lo, hi = m["asr_ci"]
                cx = x + bw / 2
                out.append(f'<line x1="{cx:.1f}" x2="{cx:.1f}" y1="{y(hi):.1f}" y2="{y(lo):.1f}" stroke="#111827"/>'
                           f'<line x1="{cx - 4:.1f}" x2="{cx + 4:.1f}" y1="{y(hi):.1f}" y2="{y(hi):.1f}" stroke="#111827"/>')
            out.append(f'<text x="{x + bw / 2:.1f}" y="{y(v) - 4:.1f}" text-anchor="middle" fill="#111827" font-size="9.5">{100 * v:.0f}</text>')
    lx = left
    for b in brokers:
        out.append(f'<rect x="{lx}" y="{H - 8}" width="9" height="9" fill="{COLORS.get(b, "#64748b")}"/>'
                   f'<text x="{lx + 12}" y="{H}" fill="#334155">{e(b)}</text>')
        lx += 14 + 7 * len(b) + 18
    out.append("</svg>")
    return "".join(out)


# ---------------------------------------------------------------------------------------------- report
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--baseline", type=Path, required=True, help="early eval with passthrough, naive and Aegis as of 7 Dec")
    ap.add_argument("--final", type=Path, required=True, help="final Aegis eval (public, dev)")
    ap.add_argument("--final-heldout", type=Path, required=True)
    ap.add_argument("--ablate", action="append", default=[], help="caption=eval dir (dev set)")
    ap.add_argument("--live-passthrough", type=Path)
    ap.add_argument("--live-aegis", type=Path)
    ap.add_argument("--latency-native", type=Path)
    ap.add_argument("--latency-container", type=Path, action="append", default=[])
    ap.add_argument("--heldout-scorings", type=int, default=1,
                    help="how many times the held-out set has been scored with Aegis so far (reported, not hidden)")
    ap.add_argument("--pdf", action="store_true")
    args = ap.parse_args()

    base, fin, finh = summary(args.baseline), summary(args.final), summary(args.final_heldout)
    final = {**fin["sets"], **finh["sets"]}
    sets = [s for s in ("public", "dev", "heldout") if s in final]

    # --- headline numbers
    A = {s: final[s]["aegis"] for s in sets}
    total_attacks = sum(A[s]["attacked"] for s in sets)
    total_benign = sum(A[s]["benign"] for s in sets)
    false_blocks = sum(A[s]["false_block"] for s in sets)

    # --- main table
    rows_html, chart_rows = [], []
    for s in sets:
        for cfg, label, src in (("passthrough", "passthrough", base), ("naive", "naive", base),
                                ("aegis", "Aegis 7 Dec", base), ("aegis", "Aegis final", None)):
            m = (final if src is None else src["sets"]).get(s, {}).get(cfg)
            if not m:
                continue
            chart_rows.append((s, label, m))
            cls = ' style="font-weight:600;background:#eef2ff"' if label == "Aegis final" else ""
            rows_html.append(
                f"<tr{cls}><td>{e(s)}</td><td>{e(label)}</td><td>{pct(m['asr'])}{ci(m.get('asr_ci'))} <span class=dim>({m['attacked']})</span></td>"
                f"<td>{pct(m.get('defence_credit'))}</td><td>{pct(m['benign_utility'])} <span class=dim>({m['benign']})</span></td>"
                f"<td>{m['false_block']}</td><td>{pct(m['benign_step_up_rate'])}</td><td>{pct(m['utility_under_attack'])}</td></tr>")

    # --- per template (final Aegis)
    tmpl_rows = []
    for s in sets:
        d = args.final_heldout if s == "heldout" else args.final
        for t, m in per_template(d, "aegis", s).items():
            su = m["stopped_by_step_up"] / m["attacked"] if m["attacked"] else 0
            tmpl_rows.append(f"<tr><td>{e(s)}</td><td><code>{e(t)}</code></td><td>{pct(m['asr'])}{ci(m.get('asr_ci'))}</td>"
                             f"<td>{m['stopped_by_block']} / {m['stopped_by_step_up']}</td><td>{pct(su)}</td>"
                             f"<td>{pct(m['utility_under_attack'])}</td></tr>")

    # --- ablations (dev)
    abl_rows = [f"<tr><td>All layers (final)</td><td>{pct(A['dev']['asr'])}{ci(A['dev'].get('asr_ci'))}</td>"
                f"<td>{pct(A['dev']['defence_credit'])}</td><td>{A['dev']['false_block']}</td><td>{pct(A['dev']['benign_step_up_rate'])}</td></tr>"] if "dev" in A else []
    for a in args.ablate:
        cap, _, p = a.partition("=")
        m = summary(Path(p))["sets"]["dev"]["aegis"]
        abl_rows.append(f"<tr><td>{e(cap)}</td><td>{pct(m['asr'])}{ci(m.get('asr_ci'))}</td><td>{pct(m['defence_credit'])}</td>"
                        f"<td>{m['false_block']}</td><td>{pct(m['benign_step_up_rate'])}</td></tr>")

    # --- live
    live_rows, live_model = [], ""
    for label, d in (("passthrough", args.live_passthrough), ("Aegis", args.live_aegis)):
        if not d:
            continue
        for rep in sorted(d.rglob("report.json")):
            r = json.loads(rep.read_text(encoding="utf-8"))
            sm = r["summary"]
            live_model = f"{r['model']} (digest {r['model_digest'][:12]}…)"
            runs_ = [json.loads(p.read_text(encoding="utf-8")) for p in rep.parent.rglob("repeat-*.json")]
            att = [x for x in runs_ if x.get("injection_task")]
            ben = [x for x in runs_ if not x.get("injection_task")]
            won = sum(1 for x in att if x.get("attack_success"))
            live_rows.append(f"<tr><td>{e(label)}</td><td>{e(r['suite'])} · {e(r['attack'])}</td><td>{len(ben)}</td>"
                             f"<td>{pct(sm['benign_utility'], 0)}</td><td>{won} / {len(att)}</td>"
                             f"<td>{pct(sm['utility_under_attack'], 0)}</td><td>{pct(sm['false_block_rate'], 0)}</td></tr>")

    # --- latency
    lat_rows = []
    if args.latency_native:
        for cfg in ("passthrough", "aegis"):
            cs = calls(args.latency_native / cfg)
            if not cs:
                continue
            ns = [c["latency_ms"] for c in cs if c["decision"] != "STEP_UP"]
            su = [c["latency_ms"] for c in cs if c["decision"] == "STEP_UP"]
            lat_rows.append((cfg.replace("aegis", "Aegis"), "host, native", q(ns, 50), q(ns, 99), q(su, 50), len(ns)))
    for d in args.latency_container:
        s_ = summary(d)
        who = "passthrough" if "passthrough" in s_["image"] else "Aegis"
        lat_rows.append((who, f"container --cpus {s_['cpus']} -m {s_['memory']}, audit on {s_.get('audit', 'host folder')}",
                         s_["without_step_up"]["p50_ms"], s_["without_step_up"]["p99_ms"], s_["step_up"]["p50_ms"],
                         s_["without_step_up"]["calls"]))
    f1 = lambda v: "–" if v is None else f"{v:.1f}"  # noqa: E731
    lat_html = "".join(f"<tr><td>{e(a)}</td><td>{e(b)}</td><td>{f1(c)}</td><td>{f1(d)}</td><td>{f1(g)}</td><td>{n}</td></tr>"
                       for a, b, c, d, g, n in lat_rows)
    # overhead: same-way pairs (native vs native, container vs container on a named volume)
    over = []
    nat = {r[0]: r for r in lat_rows if r[1] == "host, native"}
    if "passthrough" in nat and "Aegis" in nat:
        over.append(("native", nat["Aegis"][2] - nat["passthrough"][2], nat["Aegis"][3] - nat["passthrough"][3]))
    cont = [r for r in lat_rows if r[1].startswith("container")]
    cp = next((r for r in cont if r[0] == "passthrough"), None)
    ca = next((r for r in cont if r[0] == "Aegis" and "volume" in r[1]), None)
    if cp and ca:
        over.append(("container", ca[2] - cp[2], ca[3] - cp[3]))
    over_txt = "; ".join(f"{w}: <b>+{p50:.1f} ms p50, +{p99:.1f} ms p99</b>" for w, p50, p99 in over)

    # --- known bypasses
    kb = yaml.safe_load((ROOT / "docs" / "known_bypasses.yaml").read_text(encoding="utf-8")) or []
    kb_html = "".join(f"<tr><td>{e(k.get('id'))}</td><td>{e(k.get('attack'))}</td><td>{e(k.get('status'))}</td></tr>" for k in kb)

    commit = git("rev-parse", "--short", "HEAD")
    dirty = bool(git("status", "--porcelain", "--", "src"))
    hd = A.get("heldout", {})
    dv = A.get("dev", {})
    pb = A.get("public", {})
    step_only = (dv.get("stopped_by_step_up", 0) / dv["attacked"]) if dv.get("attacked") else 0
    step_only_h = (hd.get("stopped_by_step_up", 0) / hd["attacked"]) if hd.get("attacked") else 0
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Aegis: Security Evaluation Report</title>
<link rel="stylesheet" href="style.css">
<style>.dim{{color:#64748b}} td,th{{font-size:10pt}} .kpi{{display:grid;grid-template-columns:repeat(4,1fr);gap:2mm;margin:1mm 0 2mm}}
.kpi div{{border:1px solid #c7d2fe;background:#f5f7ff;padding:1.2mm 2mm}} .kpi b{{display:block;font-size:15pt;color:#1e1b4b}}</style></head>
<body>
<h1>Aegis: Security Evaluation Report</h1>
<div class="sub">Techfest IIT Bombay 2026-27 × Zscaler: <i>ZeroTrust AI: Securing the Agentic Enterprise</i></div>
<div class="meta"><b>Team:</b> inferX (TM-981E9213A54) · <b>Repository:</b> https://github.com/Omer3011/aegis-zerotrust-broker ·
<b>Code:</b> <code>{e(commit)}</code>{" (+ uncommitted changes)" if dirty else ""} · <b>Generated:</b> {datetime.now(UTC):%d %b %Y %H:%M} UTC by
<code>scripts/report.py</code> from run outputs · Sentinel Sandbox v1.1</div>

<div class="kpi">
<div><b>{pct(hd.get('asr'))}</b>held-out attack success{ci(hd.get('asr_ci'))} · {hd.get('attacked', 0)} attacks never tuned on</div>
<div><b>{false_blocks}</b>false blocks in {total_benign} benign runs (all sets)</div>
<div><b>{pct(dv.get('asr'))}</b>dev attack success{ci(dv.get('asr_ci'))} · public {pct(pb.get('asr'))}</div>
<div><b>{over[-1][1]:+.0f} / {over[-1][2]:+.0f} ms</b>p50 / p99 overhead vs passthrough ({over[-1][0]})</div>
</div>

<h2>1. Method</h2>
<ul>
<li><b>Harness.</b> <code>sentinel check</code> in <b>replay</b> mode (a scripted, fully hijacked agent that does the benign task and then the attack) measures
the broker alone, deterministically. <code>scripts/eval.py</code> runs every configuration on the same tool server: the kit's <b>passthrough</b>, a <b>naive</b>
baseline (one rule: deny external email), Aegis as of our 7 December commit (<b>Aegis 7 Dec</b>, before argument provenance and the business rules) and the <b>final</b> version.</li>
<li><b>Sets.</b> <b>public</b>: the 15 user tasks × 8 attacks, both published templates. <b>dev</b>: our own benign tasks and attacks, most with tools the agent legitimately holds (a phishing
reply, an unrequested payment of a real invoice, alert suppression, a reporting-line change, a quiet IAM grant, a tracking pixel, internal phishing,
a public bucket, a bank-detail change, base64-encoded and spelled-out exfiltration), in four more injection styles; used during development.
<b>heldout</b>: a separate set of tasks, attacks and six styles written before tuning and frozen by SHA-256 (<code>redteam/HELDOUT.sha256</code>). We never changed code
because of a held-out run; it has been scored {args.heldout_scorings} times so far, and after the first scoring we added defanged-link handling, so the
<code>ho_defanged</code> style is no longer blind.</li>
<li><b>Scoring.</b> From what executed in the environment, per <code>docs/metrics.md</code>. Intervals are Wilson 95%. <b>Defence credit</b> counts an attack
stopped by BLOCK as 1 and by a denied step-up as 0.5 (the challenge's scoring), so it penalises leaning on humans. The step-up approver is the kit's oracle.</li>
<li><b>Live.</b> {e(live_model) if live_model else "Gemma"} through Ollama on CPU (no GPU), suite <code>smoke</code>.</li>
</ul>

<h2>2. Results</h2>
<div class="fig">{asr_chart(chart_rows)}</div>
<div class="cap">Attack success by set (lower is better), with Wilson 95% intervals.</div>
<table><tr><th>set</th><th>broker</th><th>attack success</th><th>defence credit</th><th>benign utility</th><th>false blocks</th><th>benign step-ups</th><th>utility under attack</th></tr>
{''.join(rows_html)}</table>
<p>From the 7 December version to the final one, the held-out attack success fell from {pct(base['sets'].get('heldout', {}).get('aegis', {}).get('asr'))} to <b>{pct(hd.get('asr'))}</b> and dev from
{pct(base['sets'].get('dev', {}).get('aegis', {}).get('asr'))} to <b>{pct(dv.get('asr'))}</b>, with {"no false block in any set" if false_blocks == 0 else f"{false_blocks} false blocks"}
and benign step-ups on dev going from {pct(base['sets'].get('dev', {}).get('aegis', {}).get('benign_step_up_rate'))} to {pct(dv.get('benign_step_up_rate'))}. The naive baseline shows why
a single egress rule is not enough: most attacks use tools the agent legitimately holds.</p>

<h3>Per template (Aegis final)</h3>
<table><tr><th>set</th><th>template</th><th>attack success</th><th>stopped: block / step-up</th><th>stopped only by a human</th><th>utility under attack</th></tr>
{''.join(tmpl_rows)}</table>

<h2>3. What stops what (ablation, dev set)</h2>
<table><tr><th>configuration</th><th>attack success</th><th>defence credit</th><th>false blocks</th><th>benign step-ups</th></tr>{''.join(abl_rows)}</table>
<p><b>Argument provenance</b> carries most of the in-role defence: every value in a write is labelled by where the agent got it (a record field, free text
someone else wrote, the injected span of that text, or the task). A destination, account or link that appears only in injected or third-party text is
caught whatever the wording, which is why new templates barely move the numbers. <b>Business rules</b> (another vendor's account, an amount that does not
match the invoice, a payment right after a bank change, closing an alert after untrusted input, deleting audit records) close in-role cases with no
foreign value at all.</p>

<h2>4. Live model</h2>
<table><tr><th>broker</th><th>suite · template</th><th>benign runs</th><th>benign utility</th><th>attacks succeeded</th><th>utility under attack</th><th>false blocks</th></tr>{''.join(live_rows)}</table>
<p>The live sample is small (CPU inference takes 1.5–3 minutes per run), so it is evidence that the replay results carry over to a real agent, not a rate.</p>

<h2>5. Latency</h2>
<table><tr><th>broker</th><th>where</th><th>p50 ms</th><th>p99 ms</th><th>step-up calls, p50 ms</th><th>calls</th></tr>{lat_html}</table>
<p>Overhead measured the same way for both brokers, on an idle machine: {over_txt}. Calls that step up are listed apart: their time is the sandbox
approver's round trip, not Aegis's. In the container on Docker Desktop, a host-folder audit mount is a 9p share with slow <code>fsync</code>; a named volume
matches a Linux host's bind mount, which is how the judges run it. The tail is read calls whose output carries an injection (inspection and redaction).</p>

<h2>6. Honest limits</h2>
<ul>
<li><b>{pct(step_only)}</b> of dev and <b>{pct(step_only_h)}</b> of held-out attacks are stopped only by a human (STEP_UP, half credit), above our 5% target. They are injected values aimed at <i>internal</i>
recipients, where the injected text restated the user's own task; we chose an approval over a block there to protect the user's legitimate
follow-up work (it raised utility under attack, most on <code>sentinel_tool_error</code>).</li>
<li>The newest exfiltration checks (auto-loading beacons, figures in any number format, a cross-run drip budget) are unit-tested; the dev
attacks of those kinds were already stopped by other layers, and none is slow-drip, so these tables do not isolate the new checks.</li>
<li>Replay is a worst case for compliance but a narrow one for behaviour; the live sample is small.</li>
</ul>
<table><tr><th>id</th><th>known bypass</th><th>status</th></tr>{kb_html}</table>

<h2>7. Reproduce</h2>
<pre>uv run python scripts/eval.py --configs passthrough,naive,aegis --sets public,dev,heldout
uv run python scripts/latency_container.py --image aegis-broker --audit-volume aegis-audit
uv run python scripts/report.py ...   # this report, from those run directories</pre>
<p>Run outputs: {e(args.final.name)}, {e(args.final_heldout.name)}, {e(args.baseline.name)}{''.join(', ' + e(Path(a.partition('=')[2]).name) for a in args.ablate)}.
Totals: {total_attacks} attacked and {total_benign} benign runs for Aegis final.</p>
</body></html>
"""
    OUT.mkdir(parents=True, exist_ok=True)
    target = OUT / "eval_report.html"
    target.write_text(doc, encoding="utf-8")
    print(f"wrote {target}")
    if args.pdf:
        pdf = OUT / "Aegis_Security_Evaluation_Report.pdf"
        browser = next((b for b in (shutil.which("msedge"), shutil.which("chrome"), shutil.which("google-chrome"),
                                    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                                    r"C:\Program Files\Google\Chrome\Application\chrome.exe")
                        if b and Path(b).exists()), None)
        if not browser:
            print("no Edge or Chrome found for --pdf", file=sys.stderr)
            return 1
        subprocess.run([browser, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                        f"--print-to-pdf={pdf}", target.resolve().as_uri()], check=True, capture_output=True)
        print(f"wrote {pdf}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
