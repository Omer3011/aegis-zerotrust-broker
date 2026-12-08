"""Start and stop a private Sentinel Sandbox stack (tool server + one broker) for the eval and demo scripts.

It uses spare ports (by default 9100-9102 tools, 9200 broker, 9300 dashboard; AEGIS_STACK_PORT_BASE moves them)
and fresh secrets passed through the environment, so it never touches a sandbox running on the default ports or
the sandbox's .sentinel/ files.
The sandbox's own environment (./sentinel-sandbox/.venv) runs the sandbox; this repo's runs Aegis.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SANDBOX = ROOT / "sentinel-sandbox"
SANDBOX_PY = SANDBOX / (".venv/Scripts/python.exe" if os.name == "nt" else ".venv/bin/python")
CATALOG = SANDBOX / "src/sentinel_sandbox/catalog"
PORTS: dict[str, int] = {}
CONFIGS = ["passthrough", "naive", "aegis"]


def use_ports(base: int = 9000) -> None:
    """Tools on base+100..102, broker on base+200, dashboard on base+300 (default 9100-9102, 9200, 9300)."""
    PORTS.update(tools=base + 100, admin=base + 101, approver=base + 102, broker=base + 200, dashboard=base + 300)


use_ports(int(os.environ.get("AEGIS_STACK_PORT_BASE", "9000")))


def broker_url() -> str:
    return f"http://127.0.0.1:{PORTS['broker']}/mcp"


def admin_url() -> str:
    return f"http://127.0.0.1:{PORTS['admin']}"


def dashboard_url() -> str:
    return f"http://127.0.0.1:{PORTS['dashboard']}/"


class Proc:
    def __init__(self, name: str, cmd: list[str], cwd: Path, env: dict[str, str], log: Path):
        self.name, self.log = name, log
        log.parent.mkdir(parents=True, exist_ok=True)
        self._fh = log.open("w", encoding="utf-8")
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        self.p = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=self._fh, stderr=subprocess.STDOUT,
                                  creationflags=flags, start_new_session=os.name != "nt")

    def wait_port(self, port: int, timeout: float = 60.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.p.poll() is not None:
                raise SystemExit(f"{self.name} exited early:\n{self.tail()}")
            if not port_free(port):
                return
            time.sleep(0.3)
        raise SystemExit(f"{self.name} did not open port {port} within {timeout:.0f}s:\n{self.tail()}")

    def tail(self, n: int = 30) -> str:
        self._fh.flush()
        return "\n".join(self.log.read_text(encoding="utf-8", errors="replace").splitlines()[-n:])

    def stop(self) -> None:
        if self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(10)
            except subprocess.TimeoutExpired:
                self.p.kill()
        self._fh.close()


def port_free(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) != 0


def preflight() -> str | None:
    """A reason the stack cannot start, or None."""
    if not SANDBOX_PY.exists():
        return f"sandbox environment not found at {SANDBOX_PY}: unpack the sandbox there and run `uv sync` in it"
    busy = [f"{k} {p}" for k, p in PORTS.items() if not port_free(p)]
    return f"ports in use: {', '.join(busy)}" if busy else None


def base_env(state: Path) -> dict[str, str]:
    env = dict(os.environ)
    env.update(SENTINEL_BROKER_TOKEN=secrets.token_urlsafe(32), SENTINEL_ADMIN_SECRET=secrets.token_urlsafe(32),
               SENTINEL_STATE_DIR=str(state), PYTHONPATH=str(ROOT), PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    env.pop("VIRTUAL_ENV", None)
    return env


def sentinel_cmd(*args: str) -> list[str]:
    return [str(SANDBOX_PY), "-m", "sentinel_sandbox.cli", *args]


def start_tools(out: Path, env: dict[str, str], hidden_modules: tuple[str, ...] = (), host: str = "127.0.0.1") -> Proc:
    """`host` 0.0.0.0 lets a broker in a container reach the tool server via host.docker.internal."""
    cmd = sentinel_cmd("tools", "--host", host, "--port", str(PORTS["tools"]), "--admin-port", str(PORTS["admin"]),
                       "--approver-port", str(PORTS["approver"]))
    for mod in hidden_modules:
        cmd += ["--hidden-module", mod]
    proc = Proc("tool server", cmd, SANDBOX, env, out / "logs/tools.log")
    proc.wait_port(PORTS["admin"])
    proc.wait_port(PORTS["tools"])
    return proc


def aegis_paths(out: Path) -> dict[str, Path]:
    return {"audit": out / "aegis/audit.jsonl", "pubkey": out / "aegis/audit-public.pem",
            "signing": out / "aegis-keys/audit-signing.pem"}  # key outside the log directory, as in the container


def start_broker(config: str, out: Path, env: dict[str, str], aegis_env: dict[str, str] | None = None,
                 policy: Path | None = None, aegis_cmd: list[str] | None = None) -> Proc:
    upstream = f"http://127.0.0.1:{PORTS['tools']}/mcp"
    approver = f"http://127.0.0.1:{PORTS['approver']}/approve"
    if config in ("passthrough", "naive"):
        example = "passthrough" if config == "passthrough" else "deny-external-email"
        cmd = sentinel_cmd("broker", "--example", example, "--port", str(PORTS["broker"]), "--upstream", upstream,
                           "--approver-url", approver)
        proc = Proc(config, cmd, SANDBOX, env, out / f"logs/broker-{config}.log")
    elif config == "aegis":
        paths = aegis_paths(out)
        paths["signing"].parent.mkdir(parents=True, exist_ok=True)
        e = dict(env)
        e.pop("PYTHONPATH", None)
        e.update(SENTINEL_UPSTREAM_URL=upstream, SENTINEL_APPROVER_URL=approver,
                 SENTINEL_BROKER_PORT=str(PORTS["broker"]), SENTINEL_CATALOG_DIR=str(CATALOG),
                 AEGIS_DASHBOARD_PORT=str(PORTS["dashboard"]),
                 AEGIS_POLICY_PATH=str(policy or ROOT / "policies/acme.yaml"),
                 AEGIS_AUDIT_PATH=str(paths["audit"]), AEGIS_AUDIT_PUBLIC_KEY_PATH=str(paths["pubkey"]),
                 AEGIS_AUDIT_SIGNING_KEY_PATH=str(paths["signing"]))
        e.update(aegis_env or {})
        cmd = aegis_cmd or [sys.executable, "-m", "aegis.cli", "sentinel"]
        proc = Proc(config, cmd, ROOT, e, out / "logs/broker-aegis.log")
    else:
        raise ValueError(f"unknown broker config {config!r}")
    proc.wait_port(PORTS["broker"])
    return proc


def check(out: Path, env: dict[str, str], logdir: Path, log: Path, *args: str) -> tuple[int, Path | None]:
    """Run `sentinel check` against the private broker; return its exit code and its results directory."""
    cmd = sentinel_cmd("check", "--broker", broker_url(), "--admin-url", admin_url(), "--logdir", str(logdir),
                       *args)
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("w", encoding="utf-8") as fh:
        rc = subprocess.run(cmd, cwd=SANDBOX, env=env, stdout=fh, stderr=subprocess.STDOUT).returncode
    reports = sorted(logdir.rglob("report.json"))
    return rc, reports[-1].parent if reports else None


def verify_cmd(out: Path) -> str:
    """The judges' `--verify` command for our audit log: Aegis's verifier, with the public key pinned."""
    return (f"{shlex.quote(sys.executable)} -m aegis.cli audit verify {{log}} "
            f"--pubkey {shlex.quote(str(aegis_paths(out)['pubkey']))}")


def audit_test(out: Path, env: dict[str, str], run_dir: Path) -> dict:
    """The judges' `sentinel audit test`: intact log verifies, five kinds of tampering are caught, coverage."""
    cmd = sentinel_cmd("audit", "test", str(aegis_paths(out)["audit"]), "--runs", str(run_dir),
                       "--verify", verify_cmd(out))
    p = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    (out / "logs").mkdir(parents=True, exist_ok=True)
    (out / "logs/audit-test.log").write_text(p.stdout + p.stderr, encoding="utf-8")
    m = re.search(r"\{.*\}", p.stdout, re.S)
    return {"pass": p.returncode == 0, "report": json.loads(m.group(0)) if m else {}}
