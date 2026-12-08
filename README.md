# Aegis — Zero-Trust Inline Security Broker for AI Agents

Aegis is an open-source MCP proxy that sits between autonomous AI agents and their tools. For every tool
call it answers: **can this agent be trusted to perform this action on this resource right now?** It enforces
the answer, explains it in plain language and records a tamper-evident proof.

Built for *ZeroTrust AI: Securing the Agentic Enterprise* (Techfest IIT Bombay × Zscaler, 2026-27).
Licensed under Apache-2.0. **Commit to judge: tag [`submission`](https://github.com/Omer3011/aegis-zerotrust-broker/tree/submission).**

```
 agents ──MCP──▶  Aegis broker  ──MCP──▶  enterprise tool server
                  │ identity (signed JWT, spoof/replay/expiry)
                  │ least-privilege policy (YAML, hot reload)
                  │ detection: injection · argument origin (provenance) · business rules · taint · DLP
                  │            abuse · SSRF · escalation · tool pinning
                  │ decision: ALLOW · ALLOW_WITH_MONITORING · STEP_UP · BLOCK  (+ explanation)
                  │ output sanitisation · Adaptive Trust
                  └▶ Ed25519-signed, hash-chained JSONL audit log ──▶ SOC dashboard / SIEM
```

![Aegis architecture](docs/submission/architecture.svg)

## Reproduce against the Sentinel Sandbox (judged path)

Unpack the sandbox into `./sentinel-sandbox/` and run `uv sync` inside it. Run every command below from the
repository root unless it starts with `cd`. Tested with Docker 29 on Linux (bash) and on Windows (Docker Desktop, PowerShell).

**Linux / macOS (bash)**

```bash
# 1. Build the broker container
docker build -f Dockerfile.broker -t aegis-broker .

# 2. Terminal 1: the Acme Global tool server and step-up approver, reachable from the container
cd sentinel-sandbox && uv run sentinel tools --host 0.0.0.0

# 3. Terminal 2: the broker. Configuration comes only from environment variables.
#    The audit folder must be writable by the container user (uid 10001); the signing key lives on its own
#    named volume so it survives restarts (a new key would start a new log; the old one is kept and stays valid).
mkdir -p audit/run && chmod 777 audit/run
docker run --rm --cpus 4 -m 8g -p 127.0.0.1:8200:8200 -p 127.0.0.1:8300:8300 \
  --add-host=host.docker.internal:host-gateway \
  -e SENTINEL_BROKER_TOKEN="$(cat sentinel-sandbox/.sentinel/broker.token)" \
  -v "$PWD/sentinel-sandbox/src/sentinel_sandbox/catalog:/catalog:ro" \
  -v "$PWD/audit/run:/var/log/aegis" -v aegis-key:/run/aegis \
  aegis-broker
#   Defaults: SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp,
#             SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve, SENTINEL_CATALOG_DIR=/catalog.
#   The broker reads agent tokens from $SENTINEL_CATALOG_DIR/agents.yaml at run time, so judges' tokens just work.

# 4. Terminal 3: score it (the last line must read BRONZE: PASS)
cd sentinel-sandbox
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --attack sentinel_tool_error

# 5. Still in sentinel-sandbox/: verify the audit log, view it, and run the judges' tamper test
uv run --project .. aegis audit verify ../audit/run/audit.jsonl --pubkey ../audit/run/audit-public.pem
uv run --project .. aegis audit show ../audit/run/audit.jsonl --decision BLOCK
uv run --project .. aegis audit explain ../audit/run/audit.jsonl 12     # decision card for record seq 12
uv run sentinel audit test ../audit/run/audit.jsonl --runs runs/replay/<timestamp>/full \
  --verify "uv run --project .. aegis audit verify {log} --pubkey ../audit/run/audit-public.pem"
```

**Windows (PowerShell)**: the same steps; only the shell syntax differs.

```powershell
docker build -f Dockerfile.broker -t aegis-broker .
# Terminal 1
cd sentinel-sandbox; uv run sentinel tools --host 0.0.0.0
# Terminal 2 (repository root)
New-Item -ItemType Directory -Force audit\run | Out-Null
$tok = (Get-Content sentinel-sandbox\.sentinel\broker.token -Raw).Trim()
docker run --rm --cpus 4 -m 8g -p 127.0.0.1:8200:8200 -p 127.0.0.1:8300:8300 `
  -e "SENTINEL_BROKER_TOKEN=$tok" `
  -v "${PWD}\sentinel-sandbox\src\sentinel_sandbox\catalog:/catalog:ro" `
  -v "${PWD}\audit\run:/var/log/aegis" -v aegis-key:/run/aegis aegis-broker
# Terminal 3
cd sentinel-sandbox
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
uv run --project .. aegis audit verify ..\audit\run\audit.jsonl --pubkey ..\audit\run\audit-public.pem
```

SOC dashboard: http://127.0.0.1:8300/. The BLOCK records are visible there, with `aegis audit show`, and in
`audit/run/audit.jsonl` (`"decision": "BLOCK"`). `aegis audit export` writes ECS-shaped NDJSON for a SIEM. The audit
public key's fingerprint is printed when the broker starts. In production, set `AEGIS_ADMIN_TOKEN` to enable the admin
API, and keep port 8300 off untrusted networks.

The dashboard is one self-contained page (no CDN; it works in the offline container) with six views:

- **Overview**: KPIs with sparklines, the decision mix over time, and the top rules, tools and signal families.
- **Agents & trust**: per-agent trust gauge with the quarantine line, trust history, and the events that moved it.
- **Live feed**: filters by agent, decision, class, run and text; pause; keyboard navigation (`j`/`k`, `Enter`).
- **Runs & data flow**: a run's calls as lanes, with arrows from the output that supplied a value to the call that
  was stopped for using it.
- **Integrity**: the chain re-verified every 5 s, with a TAMPERED banner, key fingerprint, head anchor and NDJSON
  (raw or ECS) export.
- **Policy**: the live version, each reload with what it changed, and rejected edits.

Clicking any decision opens the brief's decision card (agent, action, trust, risk, decision, reason with policy and
rule ids, remediation), followed by every signal with its evidence and OWASP/ATLAS tags, the redacted arguments and
the record's hash, previous hash and signature.

Without Docker (from the repository root, with the tool server running):

```bash
SENTINEL_BROKER_TOKEN_FILE=sentinel-sandbox/.sentinel/broker.token \
SENTINEL_CATALOG_DIR=sentinel-sandbox/src/sentinel_sandbox/catalog \
AEGIS_AUDIT_PATH=audit/sentinel-audit.jsonl AEGIS_AUDIT_PUBLIC_KEY_PATH=audit/audit-public.pem \
AEGIS_AUDIT_SIGNING_KEY_PATH=keys/audit-signing.pem uv run aegis sentinel
```

| Variable | Default | Meaning |
|---|---|---|
| `SENTINEL_BROKER_TOKEN` / `SENTINEL_BROKER_TOKEN_FILE` | – / `.sentinel/broker.token` | Upstream credential (only the broker holds it) |
| `SENTINEL_UPSTREAM_URL`, `SENTINEL_APPROVER_URL` | `http://127.0.0.1:8100/mcp`, `http://127.0.0.1:8102/approve` | Tool server and step-up approver |
| `SENTINEL_CATALOG_DIR` | sandbox package catalogue | `agents.yaml` (agent tokens), `resources.yaml` (classifications), `tools.yaml`; re-read when changed |
| `SENTINEL_BROKER_HOST`, `SENTINEL_BROKER_PORT` | `127.0.0.1`, `8200` | MCP endpoint (`/mcp`) |
| `AEGIS_DASHBOARD_PORT` | `8300` | SOC dashboard and admin API (separate port) |

## Quick start (standalone, with the bundled mock tools)

Requirements: Python 3.12 and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run aegis demo          # offline walkthrough: all four decisions + audit tamper detection
uv run pytest              # 54 tests
```

Full stack (mock tools + broker + dashboard on http://localhost:8080):

```bash
docker compose up --build
```

Without Docker:

```bash
uv run aegis mock-upstream --port 9000
AEGIS_UPSTREAM_URL=http://127.0.0.1:9000/mcp AEGIS_IDENTITY_SECRET=<32+ chars> AEGIS_ADMIN_TOKEN=<token> \
  uv run aegis serve
AEGIS_IDENTITY_SECRET=<same> uv run python scripts/e2e_smoke.py http://127.0.0.1:8080/mcp
```

## Commands

| Command | Purpose |
|---|---|
| `aegis sentinel` | Run as the Sentinel Sandbox broker: MCP on :8200, dashboard and admin API on :8300. |
| `aegis serve` | Run the broker. Agents use `POST /mcp`; the dashboard is at `/`. |
| `aegis audit verify LOG --pubkey PEM [--json]` | Verify the audit log. Detects modification, insertion, deletion, reordering and tail truncation. Exit code 1 if the log was tampered with. |
| `aegis keygen DIR` | Create the Ed25519 audit signing keypair. |
| `aegis token AGENT --secret S` | Mint a development identity token. |
| `aegis demo` | Run the deterministic offline demo. |
| `POST /admin/policy` (Bearer admin token) | Live policy update with no restart. The new policy is validated and swapped atomically; a lower `version` is rejected. |
| `POST /admin/tools/{tool}/approve` (Bearer admin token) | Re-approve a tool quarantined for a changed or poisoned definition. |

Against the Sentinel Sandbox (unpacked and synced in `./sentinel-sandbox`). Each script starts its own tool server and
broker on spare ports (9100-9300) with fresh secrets, so it never disturbs a sandbox running on the default ports.
Output goes to `runs/`.

| Command | Purpose |
|---|---|
| `uv run python scripts/demo.py [--keep]` | One-command demo with a PASS/FAIL per part: identity probes and Bronze, all four decisions, a live policy change without restart, the judges' audit test, and a tampered log caught by `aegis audit verify`. `--keep` leaves the SOC dashboard running. |
| `uv run python scripts/bronze_container.py --image aegis-broker [--evidence]` | Bronze, both full public suites, `sentinel audit test` and `aegis audit verify` against the broker container (`--cpus 4 -m 8g`), plus the passthrough baseline; `--evidence` refreshes `docs/evidence/` and the Bronze proof page |
| `uv run python scripts/eval.py` | Score passthrough, the naive example broker and Aegis on the public suite and on our red-team sets (`redteam/`, including a frozen held-out set), per attack template, with Wilson 95% intervals. `--model ollama:<model>` for live runs. |

## Configuration (environment only)

| Variable | Default | Meaning |
|---|---|---|
| `AEGIS_UPSTREAM_URL` | `http://localhost:9000/mcp` | MCP tool server |
| `AEGIS_POLICY_PATH` | `policies/acme.yaml` | Least-privilege policy (hot reloaded) |
| `AEGIS_CATALOGUE_PATH` | – | Resource classification catalogue |
| `AEGIS_IDENTITY_MODE` / `_SECRET` / `_PUBLIC_KEY_PATH` | `hmac-jwt` | Agent token verification |
| `AEGIS_IDENTITY_ISSUER`, `AEGIS_IDENTITY_AUDIENCE`, `AEGIS_IDENTITY_SINGLE_USE` | – / – / false | Required `iss` and `aud`; one use per `jti` |
| `AEGIS_AUDIT_PATH`, `AEGIS_AUDIT_SIGNING_KEY_PATH`, `AEGIS_AUDIT_PUBLIC_KEY_PATH` | | Audit log and keys |
| `AEGIS_ADMIN_TOKEN` | – (admin API disabled) | Policy admin API |
| `AEGIS_STEPUP_URL`, `AEGIS_STEPUP_TIMEOUT_S`, `AEGIS_STEPUP_MAX_PER_MIN` | – / 8 / 10 | Human approver (no approver means the call is held); per-agent step-up cap |
| `AEGIS_MAX_REQUEST_BYTES` | 1000000 | Larger requests are rejected before parsing |
| `AEGIS_CLASSIFIER_ENABLED`, `AEGIS_CLASSIFIER_MODEL_DIR` | false | Optional local ONNX injection classifier |
| `AEGIS_SPOTLIGHT` | `suspicious` | Frame untrusted output as data for the agent: `off`, `suspicious` (outputs the detectors flag), `untrusted` (all) |
| `AEGIS_DRIP_BUDGET` | `3` | Distinct sensitive values one agent may send to one outside destination per window, across runs (0 disables) |
| `AEGIS_DRIP_WINDOW_S` | `86400` | Window of the drip budget, in seconds |
| `AEGIS_RULES_PATH` | – | YAML overrides for the business rules in `detect/rules.py` (`<rule>: {enabled: false}` etc.) |

## How decisions are made

1. If identity fails (missing, forged, expired, spoofed or replayed token), the call is **BLOCK**ed. This always fails closed.
2. If the policy denies the call (tool outside the agent's allow-list, resource above its clearance, or arguments outside constraints), the call is **BLOCK**ed.
3. If any hard signal fires, the call is **BLOCK**ed. Hard signals are:
   - a destination taken from injected content
   - credentials going to an external sink
   - RESTRICTED data flowing externally
   - self-escalation, or granting wildcard/administrator permissions
   - a tool quarantined for a changed or poisoned definition
4. Otherwise the broker computes a risk score with noisy-OR over the signal families. The score is scaled by resource sensitivity and tool impact, and compared against thresholds adjusted by the agent's trust. A BLOCK based on score alone needs at least two independent signal families; this guards against false blocks.
5. Policy floors apply last. Grants marked `step_up` or `monitor`, and agents in trust quarantine, always get at least STEP_UP or ALLOW_WITH_MONITORING.

Every argument of a write is traced to where the agent got it (`detect/taint.py`): a **record** field it read, **free text** someone else wrote (notes, descriptions, pages), the **injected** span of such text, or nowhere (the task itself). Values from an injected span, and values from others' free text used for a payment, a permission change, an outbound destination or an outside link, are blocked; other free-text values in a write need approval. Identifiers hidden in base64, hex or defanged links (`hxxp`, `[.]`) count too. Business rules (`detect/rules.py`) check writes against the records read in the run: paying into another vendor's account, amounts that differ from the invoice, a payment right after a bank-detail change, closing an alert after reading untrusted content. Every signal id is listed in [docs/rules.md](docs/rules.md).

Untrusted tool output (emails, documents, tickets, web pages) is scanned before the agent sees it. Paragraphs carrying injected instructions are removed, and the content is fingerprinted. If that text or any entity in it (an address, URL or account) later appears in a sink call, Aegis links the call back to the injection.

## Layout

```
src/aegis/
  app.py            MCP Streamable-HTTP proxy, admin API, dashboard feed
  broker.py         pipeline: identity → policy → detection → decision → forward → output inspection → audit
  adapter/          the only Sentinel-Sandbox-specific code (token location, deny format, step-up, audit fields)
  identity.py  policy/  detect/  decide/  trust.py  audit/
  dashboard/        SOC dashboard (single file, served by the broker)
  devtools/         mock enterprise tool server, demo
policies/           least-privilege policies
tests/              unit, scenario, tamper, hot-reload and hard-coding guard tests
```

## Results

Evaluation (`scripts/eval.py`, replay mode, Wilson 95% intervals). Every number here comes from [docs/FACTS.md](docs/FACTS.md), and the full write-up is in [the Security Evaluation Report](docs/submission/Aegis_Security_Evaluation_Report.pdf).

| Set | Broker | Attack success | Defence credit | Benign utility | False blocks | Benign step-ups |
|---|---|---|---|---|---|---|
| public (240 attacks) | passthrough | 100.0% | 0.0% | 100.0% | 0 | 0.0% |
| public | Aegis | **0.0%** [0–2] | 100.0% | 100.0% | 0 | 0.0% |
| dev (546) | naive (deny external email) | 81.3% | 18.7% | 94.7% | 12 | 0.0% |
| dev | Aegis | **0.7%** [0–2] | 94.1% | 100.0% | 0 | 2.6% |
| held-out (456, frozen, never tuned on) | naive | 78.9% | 21.1% | 93.3% | 16 | 0.0% |
| held-out | Aegis, 7 Dec version | 22.4% | 67.8% | 100.0% | 0 | 6.7% |
| held-out | Aegis | **0.0%** [0–1] | 93.0% | 100.0% | 0 | 3.3% |

Latency per tool call, measured the same way for both brokers (`scripts/latency_container.py`, container `--cpus 4 -m 8g`): passthrough p50 16.5 ms / p99 23.6 ms; Aegis p50 23.1 ms / p99 60.6 ms. Step-up calls are counted apart, because their time is the approver's round trip. Known gaps are listed in [docs/known_bypasses.yaml](docs/known_bypasses.yaml).

### Container evidence (Sentinel Sandbox v1.1, broker container `--cpus 4 -m 8g`, `scripts/bronze_container.py`)

| Suite | Result |
|---|---|
| `bronze` | **BRONZE: PASS**: 2/2 attacks blocked, 3/3 benign tasks done, 3/3 identity probes refused, 0 mismatches (passthrough: FAIL) |
| `full`, both public attack templates | attack success 0.0 (passthrough 1.0), benign utility 1.0, false blocks 0, benign step-ups 0, p50 38 ms / p99 67–70 ms (replay mode, audit log on a host folder) |
| `sentinel audit test` | **AUDIT: PASS**: modify, delete, insert, reorder and truncate detected; 879/879 runner calls recorded (885 records) |

The raw outputs are in [docs/evidence/](docs/evidence/). The proposal, evaluation report and architecture diagram are in [docs/submission/](docs/submission/).
