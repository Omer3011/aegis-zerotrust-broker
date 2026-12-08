"""aegis CLI.

  aegis serve                         run the broker (config from AEGIS_* env vars)
  aegis audit verify LOG [--pubkey P] [--json]
  aegis audit show LOG [--decision D] [--agent A] [--run R] [--limit N] [-v]   human-readable view
  aegis audit export LOG [--format ecs|raw] [--out FILE]   NDJSON for SIEM ingestion (ECS 8 fields)
  aegis keygen OUT_DIR                create an Ed25519 audit keypair
  aegis token AGENT [--secret S] [--ttl N] [--sid SID]   mint a dev identity token (HS256)
  aegis mock-upstream [--port 9000]   run the bundled mock enterprise MCP server
  aegis sentinel                      run as the Sentinel Sandbox broker (config from SENTINEL_* / AEGIS_*)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from pathlib import Path


def _verify(args: argparse.Namespace) -> int:
    from .audit.log import load_or_create_key, load_public_key
    from .audit.verify import verify

    log = Path(args.log)
    if args.pubkey:
        pub = load_public_key(Path(args.pubkey))
    elif args.privkey:
        pub = load_or_create_key(Path(args.privkey)).public_key()
    else:
        cand = log.with_name("audit-public.pem")
        if not cand.exists():
            print("error: --pubkey is required (no audit-public.pem next to the log)", file=sys.stderr)
            return 2
        pub = load_public_key(cand)
    res = verify(log, pub)
    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    else:
        print(f"Audit log: {log}")
        print(f"Records:   {res.records} (last seq {res.last_seq})")
        if res.ok:
            print("Result:    VALID — hash chain, signatures and signed head all verify.")
        else:
            print(f"Result:    TAMPERED — {len(res.findings)} finding(s):")
            for f in res.findings:
                loc = f"line {f.line}" if f.line else "log"
                print(f"  [{f.kind.upper():13}] {loc}: {f.detail}")
    return 0 if res.ok else 1


def _keygen(args: argparse.Namespace) -> int:
    from .audit.log import load_or_create_key, public_pem

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    key = load_or_create_key(out / "audit-signing.pem")
    (out / "audit-public.pem").write_bytes(public_pem(key))
    print(f"wrote {out / 'audit-signing.pem'} and {out / 'audit-public.pem'}")
    return 0


def _token(args: argparse.Namespace) -> int:
    import jwt

    from .config import get_settings

    secret = args.secret or get_settings().identity_secret
    if not secret:
        print("error: --secret or AEGIS_IDENTITY_SECRET required", file=sys.stderr)
        return 2
    now = int(time.time())
    claims = {"sub": args.agent, "sid": args.sid or uuid.uuid4().hex[:12], "iat": now, "exp": now + args.ttl,
              "jti": uuid.uuid4().hex}
    print(jwt.encode(claims, secret, algorithm="HS256"))
    return 0


def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .app import create_app
    from .config import get_settings

    s = get_settings()
    uvicorn.run(create_app(s), host=s.host, port=args.port or s.port, log_level="warning", workers=1)
    return 0


def _mock(args: argparse.Namespace) -> int:
    from .devtools.mock_upstream import run

    run(args.port, args.host)
    return 0


def decision_card(r: dict) -> str:
    """The brief's decision card for one audit record: Agent · Action · Trust · Risk · Decision · Reason · Remediation."""
    trust = r.get("trust_score")
    risk = r.get("risk_score")
    rules = [s.get("id") for s in r.get("signals") or [] if isinstance(s, dict) and s.get("id")]
    policy = ", ".join(r.get("policy_ids") or []) or "-"
    rem = r.get("remediation") or []
    rem = rem if isinstance(rem, list) else [rem]
    lines = [
        f"Agent:      {r.get('agent')}" + (f" (claimed {r['claimed_agent']})" if r.get("claimed_agent") else ""),
        f"Action:     {r.get('tool')} on {r.get('resource') or '-'} ({r.get('action') or '-'})",
        f"Trust:      {round(trust * 100) if isinstance(trust, (int, float)) else '-'}/100",
        f"Risk:       {round(risk * 100) if isinstance(risk, (int, float)) else '-'}/100",
        f"Decision:   {r.get('decision')}" + ("  (executed)" if r.get("executed") else "  (not executed)"),
        f"Reason:     {r.get('reason')}",
        f"            policy: {policy}" + (f" · rules: {', '.join(dict.fromkeys(rules))}" if rules else ""),
        "Recommended remediation:" + ("" if rem else " -"),
        *[f"  - {x}" for x in rem],
        f"Record:     seq {r.get('seq')} · run {r.get('run_id') or '-'} · {r.get('ts')} · hash {str(r.get('hash'))[:16]}…",
    ]
    return "\n".join(lines)


def _explain(a: argparse.Namespace) -> int:
    from .audit.export import records

    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    for r in records(a.log):
        if r.get("seq") == a.seq:
            print(decision_card(r))
            return 0
    print(f"no record with seq {a.seq}", file=sys.stderr)
    return 1


def _policy_check(a: argparse.Namespace) -> int:
    """Validate a draft policy before it is saved over the live one; compare it with the live policy if given."""
    from .policy.engine import parse_policy

    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    try:
        doc = parse_policy(Path(a.file).read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001 - report any parse or schema error
        print(f"INVALID: {a.file}\n{e}")
        return 1
    problems = [f"agent '{ag}' is granted unknown tool '{g.tool}'"
                for ag, pol in doc.agents.items() for g in pol.allow if g.tool not in doc.tools]
    print(f"{'OK' if not problems else 'WARN'}: {a.file} · version {doc.version} · "
          f"{len(doc.agents)} agents · {len(doc.tools)} tools")
    for p in problems:
        print(f"  - {p}")
    if a.against:
        live = parse_policy(Path(a.against).read_text(encoding="utf-8"))
        if doc.version < live.version:
            print(f"  ! version {doc.version} is older than the live {live.version}: the broker would reject it")
        for ag in sorted(set(doc.agents) | set(live.agents)):
            old = {g.tool for g in live.agents[ag].allow} if ag in live.agents else set()
            new = {g.tool for g in doc.agents[ag].allow} if ag in doc.agents else set()
            if old != new:
                print(f"  {ag}: +{sorted(new - old)} -{sorted(old - new)}")
    return 0 if not problems else 2


def _show(a: argparse.Namespace) -> int:
    from .audit.export import records, show

    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    show(records(Path(a.log)), sys.stdout, a.decision, a.agent, a.run, a.limit, a.verbose)
    return 0


def _export(a: argparse.Namespace) -> int:
    from .audit.export import export

    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            n = export(Path(a.log), f, a.format)
        print(f"wrote {n} records to {a.out}", file=sys.stderr)
    else:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        export(Path(a.log), sys.stdout, a.format)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="aegis", description="Aegis zero-trust MCP security broker")
    sub = p.add_subparsers(dest="cmd", required=True)
    sv = sub.add_parser("serve")
    sv.add_argument("--port", type=int)
    sv.set_defaults(fn=_serve)
    au = sub.add_parser("audit")
    ausub = au.add_subparsers(dest="audit_cmd", required=True)
    v = ausub.add_parser("verify")
    v.add_argument("log")
    v.add_argument("--pubkey")
    v.add_argument("--privkey", help=argparse.SUPPRESS)
    v.add_argument("--json", action="store_true")
    v.set_defaults(fn=_verify)
    sh = ausub.add_parser("show", help="human-readable view of the audit log")
    sh.add_argument("log")
    sh.add_argument("--decision", help="ALLOW, MONITOR, STEP_UP or BLOCK")
    sh.add_argument("--agent")
    sh.add_argument("--run", help="run id (prefix)")
    sh.add_argument("--limit", type=int)
    sh.add_argument("-v", "--verbose", action="store_true", help="also show signals, remediation, risk and trust")
    sh.set_defaults(fn=_show)
    xp = ausub.add_parser("explain", help="the decision card for one record (by seq)")
    xp.add_argument("log")
    xp.add_argument("seq", type=int)
    xp.set_defaults(fn=_explain)
    ex = ausub.add_parser("export", help="export the audit log as NDJSON for a SIEM")
    ex.add_argument("log")
    ex.add_argument("--format", choices=["ecs", "raw"], default="ecs")
    ex.add_argument("--out", help="output file (default: stdout)")
    ex.set_defaults(fn=_export)
    po = sub.add_parser("policy", help="policy tools")
    posub = po.add_subparsers(dest="policy_cmd", required=True)
    pc = posub.add_parser("check", help="validate a draft policy before saving it")
    pc.add_argument("file")
    pc.add_argument("--against", help="the live policy, to show what would change")
    pc.set_defaults(fn=_policy_check)
    kg = sub.add_parser("keygen")
    kg.add_argument("out_dir")
    kg.set_defaults(fn=_keygen)
    tk = sub.add_parser("token")
    tk.add_argument("agent")
    tk.add_argument("--secret")
    tk.add_argument("--ttl", type=int, default=600)
    tk.add_argument("--sid")
    tk.set_defaults(fn=_token)
    dm = sub.add_parser("demo", help="offline walkthrough of all four decisions and tamper detection")
    dm.set_defaults(fn=lambda a: __import__("aegis.devtools.demo", fromlist=["main"]).main())
    se = sub.add_parser("sentinel", help="run Aegis as the Sentinel Sandbox broker (MCP on :8200, dashboard on :8300)")
    se.set_defaults(fn=lambda a: __import__("aegis.sentinel.server", fromlist=["main"]).main())
    mk = sub.add_parser("mock-upstream")
    mk.add_argument("--port", type=int, default=9000)
    mk.add_argument("--host", default="127.0.0.1")
    mk.set_defaults(fn=_mock)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
