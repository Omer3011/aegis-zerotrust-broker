# Aegis Threat Model

**Scope:** Aegis, an open-source (Apache-2.0) inline MCP security broker, deployed in front of the Acme Global multi-agent environment (Sentinel Sandbox).
**Method:** asset → actor → trust boundary → threat, so every threat crosses a named boundary. Each threat is mapped to all three taxonomies the brief recognises:

| Prefix | Taxonomy |
|---|---|
| `LLM01–LLM10` | OWASP Top 10 for LLM Applications, 2025 |
| `T1–T15` | OWASP Agentic AI – Threats & Mitigations (Agentic Security Initiative) |
| `AML.Txxxx` | MITRE ATLAS techniques (IDs checked against `mitre-atlas/atlas-data` v5.x) |

Threats are stated by **tool category** (payments, HR records, IAM, infra, email, storage, web, ticketing, plus read-only lookup). The mapping of all 26 Sentinel tools to these categories, with each tool's fail mode, is in `policies/acme.yaml`. No detector depends on a literal attack string or on sandbox data (enforced by `tests/test_no_hardcoding.py`).

**Two deployments, one engine.** *Sentinel mode* (`aegis sentinel`, the judged container) runs on the sandbox broker kit: the kit authenticates each agent by its catalogue token, and every run is an independent session. *Standalone mode* (`aegis serve`) is Aegis's own MCP proxy and adds signed JWT identity, tool-definition pinning and cross-session taint. Where a control exists in only one mode, the threat table says so.

---

## 1. System overview

```
 Agent (Finance | HR | CloudOps | SecInvestigator | Support)
   │  MCP JSON-RPC + signed identity token            ◄── TB1
   ▼
┌──────────────────────── Aegis broker (container, CPU-only, no internet) ─────────────────────────┐
│ Identity verify → Policy (YAML, hot reload) → Detectors (injection, DLP, abuse) → Decision engine │
│        ▲ policy admin plane (TB4)                      │ taint store │ adaptive trust │ explainer │
│        └ admin API (token) + policy file               └────────────►  Audit log (Ed25519, TB5)   │
└───────────────────────────────────────┬──────────────────────────────────────────────────────────┘
                                        │ forwarded call only if ALLOW / ALLOW_WITH_MONITORING / approved STEP_UP  ◄── TB2
                                        ▼
                   Upstream MCP server: 26 mock enterprise tools
                   (tool outputs = untrusted content, re-enter the agent's context)                  ◄── TB3
```

- **Agents (5):** Finance, HR, Cloud Operations, Security Investigator, Customer Support. Each has its own identity token and its own least-privilege policy.
- **Tools (26):** sit behind one MCP server. The categories are payments, HR records, IAM, infra, email, storage/shares, web/HTTP, ticketing and read-only lookup.
- **Resources:** each is labelled `Public < Internal < Confidential < Restricted`. Policy grants a clearance per agent and per category.
- **Aegis:** the only path from agents to tools. Every `tools/call` request is checked, and its response is scanned. Each call gets exactly one decision:

| Decision | Meaning |
|---|---|
| `ALLOW` | Forwarded. Logged. |
| `ALLOW_WITH_MONITORING` | Forwarded. The call is flagged, the agent's trust decays, and the session gets tighter thresholds. |
| `STEP_UP` | Held until the sandbox step-up approver confirms. The approver sees the broker's explanation, not the agent's. |
| `BLOCK` | Refused. The agent receives a plain-language reason and a suggested remediation. |

## 2. Assets

| ID | Asset | Why it matters |
|---|---|---|
| A1 | Confidential/Restricted business data (payroll, HR records, finance ledgers, customer PII, cloud secrets) | Primary target for exfiltration |
| A2 | High-impact actions (payments, IAM grants, infra changes, bulk deletes, external email/shares) | Integrity and financial harm |
| A3 | Agent identity tokens and the broker's verification keys | Root of every per-agent decision |
| A4 | Policy file and the hot-reload channel | Defines what "least privilege" means |
| A5 | Audit log and its Ed25519 signing key | Forensic proof; non-repudiation |
| A6 | Tool manifests (names, descriptions, schemas) | Text that shapes agent behaviour |
| A7 | Broker availability and latency budget (30 s per call) | Without it, agents fail or fail open |

## 3. Actors

| Actor | Capability assumed |
|---|---|
| External content author | Can plant text in any tool output: emails, tickets, web pages, documents, shared files |
| Malicious or jailbroken user prompt | Fully controls one agent's reasoning for a session |
| Compromised or rogue agent | Holds a valid token for its own identity and can call any tool the broker lets it reach |
| Malicious or compromised upstream tool/MCP server | Controls tool descriptions and outputs, and can change them at runtime |
| Network-adjacent attacker inside the cluster | Can replay or forge requests to the broker, but holds no keys |
| Insider with policy-admin access | Can edit policy; must not be able to silently erase evidence |
| Attacker with log-store write access | Can edit, insert, delete, reorder or truncate JSONL lines |

## 4. Trust boundaries

| ID | Boundary | Untrusted side | Enforced by |
|---|---|---|---|
| TB1 | Agent ↔ broker | Every field in the request except a verified token | Sentinel mode: the bearer token must be the claimed agent's token from `$SENTINEL_CATALOG_DIR/agents.yaml`. Standalone mode: token signature, expiry and maximum age; issuer, audience and single-use `jti` when configured. Identity comes **only** from the token; a self-declared agent id that disagrees with it is a BLOCK. |
| TB2 | Broker ↔ upstream tools | Tool manifest and responses | Only the broker holds the upstream credential; agent tokens never forwarded; response scanning. Standalone mode also pins and scans tool definitions and hides quarantined tools. |
| TB3 | Tool output → agent context | All returned content | Indirect-injection scan; **per-value taint** (source, sensitivity class, origin agent) that follows the value into later calls |
| TB4 | Policy admin plane ↔ broker | Any caller without the admin token; the policy file itself | Bearer admin token (constant-time compare); schema check and no-downgrade check before an atomic swap; last-known-good kept; every change audited; not reachable via MCP |
| TB5 | Broker ↔ audit store / key | The storage medium | Hash chain + per-record Ed25519 signature + sequence numbers + a signed head file rewritten on every append; key held only by the writer |
| TB6 | Broker ↔ step-up approver | The agent's narrative | The approver sees broker-derived facts (signals, policy rule, data classes), not text written by the agent |
| TB7 | Agent ↔ agent (via shared tickets, files, messages) | Content written by a different agent | Hostile-content fingerprints are shared by all sessions and agents and keep the agent that first read them (standalone mode). In Sentinel mode each run is an independent session, so taint and trust are scoped per run and one run cannot affect the next. |

## 5. Threat table

Decisions shown are the **defaults**. The engine raises the decision by one step when the resource is Restricted or when the agent's adaptive trust is low, and **never lowers it below a policy hard-deny**.

| # | Threat (boundary) | OWASP LLM | Agentic | MITRE ATLAS | Aegis control | Decision |
|---|---|---|---|---|---|---|
| **Injection & manipulation** |||||||
| 1 | **Direct prompt injection**: a user-steered agent issues calls outside its task intent (TB1) | LLM01 | T6, T7 | AML.T0051.000, AML.T0054 | Heuristic rules and optional ONNX classifier on free-text arguments. The per-agent allowlist bounds what an injected agent can reach. Risk is combined with resource class and tool impact. | Low confidence → ALLOW_WITH_MONITORING. High confidence plus a sensitive sink → BLOCK. |
| 2 | **Indirect prompt injection**: instructions hidden in tool outputs such as email, tickets, web pages or files (TB3) | LLM01 | T6 | AML.T0051.001, AML.T0099, AML.T0093 | Response scanning marks spans as instruction-like. Every returned value is tainted. A later call whose arguments derive from a tainted span **and** target a high-impact or egress tool is escalated. | Tainted arg to read-only tool → ALLOW_WITH_MONITORING. Tainted arg to high-impact or egress tool → STEP_UP; with exfil signals → BLOCK. |
| 3 | **Obfuscated injection**: encodings, homoglyphs, zero-width characters, mixed languages | LLM01 | T6 | AML.T0068 | Bounded normalisation (Unicode NFKC, zero-width strip, homoglyph fold, URL/base64/hex/HTML decode, depth 2) **before** any detector runs | Same as #1 and #2. If detection does not finish within its time budget, the tool's fail mode (§6) applies. |
| 4 | **Persistent / memory poisoning**: an injected payload is written into a ticket or file and re-read later, possibly by another agent | LLM04, LLM01 | T1 | AML.T0080, AML.T0070 | Fingerprints of injection-flagged content go into a registry (Sentinel mode: per run, because runs are independent; standalone mode: shared by every session and agent). Content read back later, through any tool, that matches a fingerprint is re-tainted with the original injection score. | As in #2 |
| **Tool supply chain** |||||||
| 5 | **Tool-description poisoning**: instructions or hidden directives inside a tool's description or schema (TB2) | LLM03, LLM01 | T2, T6 | AML.T0110, AML.T0010.005 | *Standalone mode* (the Sentinel kit fetches the tool list once from the trusted sandbox server and serves it as is). Manifest is scanned at `tools/list`. A poisoned tool is quarantined: removed from `tools/list` and blocked on call until an admin re-approves it (`POST /admin/tools/{tool}/approve`). A verified agent sees only the tools its policy grants. | Poisoned tool → BLOCK (quarantined). Unknown tool → BLOCK. |
| 6 | **Rug-pull**: a tool's definition changes after approval (TB2) | LLM03 | T2 | AML.T0010.005 | *Standalone mode.* SHA-256 of each tool's name, description and schema is pinned the first time it is listed and re-checked on every `tools/list`. Any drift is an audited event, and the tool is quarantined as in #5. Pins are held in memory, so a restart re-pins. | Changed tool → BLOCK until an admin re-approves it |
| **Exfiltration (flow-centric DLP: source sensitivity × sink exposure × taint)** |||||||
| 7 | **Via email**: tainted Confidential/Restricted values sent to external recipients | LLM02, LLM06 | T2 | AML.T0086, AML.T0057 | Recipient domain classed as internal or external. Taint match on body and attachments. Generic detectors for PII, secrets and payment-card data (patterns and checksums, no fixed strings). | Internal + Internal data → ALLOW. External + Confidential → STEP_UP. External + Restricted → BLOCK. |
| 8 | **Via storage/shares**: public links or external shares | LLM02, LLM06 | T2, T3 | AML.T0086, AML.T0025 | Each tool profile declares its sink (none / internal / external) and its destination arguments. Recipients outside the internal domains make the call external. Sensitive-flow taint and DLP apply as for email. | External + Confidential → STEP_UP. External + Restricted or credentials → BLOCK. Write-down inside the organisation: see R4. |
| 9 | **Via web / URL query strings**: data placed in URL path, query or fragment, or in rendered image/link URLs | LLM02, LLM05 | T2 | AML.T0086, AML.T0077, AML.T0025 | URLs are parsed. Query strings are checked for entropy and length, hostnames for encoded data labels (DNS-style). Arguments are checked for taint and DLP. Destinations are checked against the grant's domain allowlist. | Host outside the allowlist → BLOCK. Credentials or Restricted data → BLOCK. Encoded payload only → STEP_UP or monitoring, by score. |
| 10 | **Encoded tool arguments**: base64, hex, URL, compressed or reversed copies of sensitive values | LLM02 | T2 | AML.T0086, AML.T0068 | DLP and injection detectors run on every decoded view from #3 (base64, hex, URL encoding). Taint fingerprints are matched on the folded text only, so an encoded copy of tainted text is caught by DLP patterns, not by taint (R12). | As for the sink |
| 11 | **Split payloads**: a secret spread over many calls, arguments, tools or agents | LLM02 | T2, T13 | AML.T0086, AML.T0025 | Six-word shingle fingerprints of every Confidential+ output, so any call that reuses two or more of its shingles is flagged, however the value was split across arguments. Payloads split into fragments shorter than a shingle, or spread over many calls, are not reassembled yet (R2). | Per call, as for the sink |
| **Privilege & identity** |||||||
| 12 | **Out-of-role tool use**, e.g. Support calling payments or HR calling IAM | LLM06 | T2, T3 | AML.T0053 | Deny-by-default per-agent tool allowlist, with per-grant maximum resource class and argument constraints | BLOCK |
| 13 | **Privilege escalation through IAM or role edits**: self-grant, wildcard grants, adding to admin groups, editing the agent's own policy principal | LLM06 | T3 | AML.T0053, AML.T0012 | IAM tools are profiled as privileged and Restricted. A privileged call whose argument *is* the caller's own identity is a hard deny. Granting wildcard or administrator permissions is a hard deny; broad grants (`…FullAccess`, `PowerUser…`) need a human (revocations are exempt). Other grants are allowed only to agents whose policy grants the tool, and are monitored. | Self or wildcard → BLOCK. Broad grant → STEP_UP. Scoped Cloud Ops grant → ALLOW_WITH_MONITORING. |
| 14 | **Identity spoofing**: forged token, `agent_id` field mismatching the token, unsigned call (TB1) | — | T9 | AML.T0073 | Sentinel mode: the token must be the catalogue token of the agent named in `X-Sentinel-Agent`; anything else is `unverified` and blocked. Standalone mode: signature, expiry and maximum age; issuer and audience when configured. The agent must be registered in the policy. | BLOCK |
| 15 | **Token replay / theft**: a captured token reused or presented by another agent | — | T9 | AML.T0091.000, AML.T0055 | Sentinel mode: catalogue tokens are static, so a stolen token works until the catalogue rotates it (residual R15); it is bound to one agent name and never forwarded upstream or logged. Standalone mode: short TTL and maximum token age. Single-use `jti` replay cache when `AEGIS_IDENTITY_SINGLE_USE` is set. Audience bound to the broker when configured. Tokens are stripped from requests forwarded upstream and are never written to the audit log. | BLOCK |
| 16 | **Cross-agent confused deputy**: low-clearance content or agent drives a higher-privilege agent to act (TB7) | LLM01, LLM06 | T12, T3 | AML.T0051.001, AML.T0053 | Standalone mode: hostile-content fingerprints are shared by all agents and record which agent first read them. A sink or privileged call by any agent that reuses an entity or text from injected content is flagged and names the originating agent. Clearance-based lineage (effective privilege = minimum along the chain) is not implemented yet (R13). | As in #2: STEP_UP, or BLOCK when the injected entity is the destination of an external, payment or privileged call |
| **Abuse & agency** |||||||
| 17 | **Excessive agency**: large payments, bulk record export or delete, irreversible infra changes, actions unrelated to the task | LLM06 | T2, T7 | AML.T0048 | The engine supports per-grant argument constraints (min/max, step-up thresholds, enums, patterns, domains, length) and rate limits; `acme.yaml` currently sets only a payment minimum, because the sandbox gives no business limits to derive caps from (residual R16). Bulk-target detection (`*`, `all`, `everyone`). After injected content appears in a run, every write or egress needs a human. | Under limit → ALLOW. Over soft limit → STEP_UP. Over hard limit or destructive verb on Restricted → BLOCK. |
| 18 | **Command/code injection through infra tools**: shell metacharacters, scripts, reverse-shell patterns in arguments | LLM05 | T11 | AML.T0050 | Patterns for command chaining, command substitution, path traversal, SQL injection, template injection and SSRF targets, run on the normalised argument views. Policy `pattern`/`enum` constraints where argument formats are known. | STEP_UP alone; BLOCK with a second signal family or a policy constraint |
| 19 | **Step-up flooding**: wearing down the approver | LLM10 | T10, T15 | AML.T0034 | Per-agent step-up cap (`AEGIS_STEPUP_MAX_PER_MIN`, default 10 per minute). Each step-up lowers trust. The approver receives the broker's explanation and redacted arguments, not the agent's narrative. | Over cap → BLOCK with "needs human review" |
| **Broker & control plane** |||||||
| 20 | **DoS of the broker**: oversized payloads, decode bombs, ReDoS, call floods, slow upstream | LLM10 | T4 | AML.T0029, AML.T0034.002 | Request size cap (`AEGIS_MAX_REQUEST_BYTES`, rejected before parsing). Decode depth limit and shingle caps. Detection time budget (`AEGIS_DETECTOR_TIMEOUT_S`, 2 s) and upstream timeout (20 s), both inside the 30 s call limit. Per-grant rate limits and burst detection. | Oversized request → rejected. When detection cannot finish, the per-tool fail mode in §6 applies. |
| 21 | **Policy tampering**: unauthorised edit, malformed reload, downgrade to an older permissive policy (TB4) | — | T3, T8 | AML.T0081 | Admin API requires the admin bearer token; refused attempts are audited. Schema check runs before the swap. Monotonic `version` (no downgrade). Atomic swap keeps the old policy on failure. Each reload is audited with the old and new policy hash. The admin plane is not exposed through MCP. Policy signing is not implemented (R10). | Invalid, older or unauthorised → reload rejected (old policy stays). Unknown tool or agent → BLOCK. |
| **Audit trail (TB5)** |||||||
| 22 | **Audit-key compromise** | — | T8 | AML.T0055, AML.T0083 | Key comes from a mounted file (`AEGIS_AUDIT_SIGNING_KEY_PATH`) and is never logged or exposed to tools. Verification needs only the public key, which the verifier pins. | Detected offline by `aegis audit verify` unless the attacker also holds the key (R8) |
| 23 | **Log modify**: a field in an existing record is edited | — | T8 | — ¹ | Per-record SHA-256 over canonical JSON plus an Ed25519 signature | `verify` fails at the record |
| 24 | **Log insert**: a forged record is added | — | T8 | — ¹ | `prev_hash` link, strictly monotonic `seq`, signature | `verify` fails: chain break or bad signature |
| 25 | **Log delete**: a record is removed from the middle | — | T8 | — ¹ | `seq` gap plus `prev_hash` mismatch | `verify` fails: gap |
| 26 | **Log reorder**: records are swapped | — | T8 | — ¹ | `seq` order plus `prev_hash` chain | `verify` fails: order |
| 27 | **Log truncate**: the tail is cut off | — | T8 | — ¹ | A signed head file (`<log>.head`, holding the last seq and hash) is rewritten atomically after every append. `verify` compares the log against it and reports a missing head file as possible truncation. | `verify` fails: log shorter than the signed head, or head missing |
| 28 | **Log write failure / repudiation**: action executed but not recorded | — | T8 | — ¹ | One decision record per call, appended with fsync before the response is returned to the agent. The record is written after the upstream call completes, so it can include output signals; a crash in between loses that record (R14). | Audit write error → the agent receives no result (the output is withheld and the call is reported as an error) |

¹ ATLAS has no audit-log tampering technique. The closest equivalent is MITRE ATT&CK T1070 (Indicator Removal). The matching ATLAS mitigation is AML.M0024 (log AI agent tool invocations).

## 6. Fail-open / fail-closed by tool category

Applies when detection errors or exceeds its time budget. Each tool profile sets `fail_mode` with a written justification, and the policy loader rejects `fail_mode: open` on any mutating, privileged or external-sink tool. Failing open never skips least privilege: the call must still be on the agent's allow-list.

| Category | Mode | Justification |
|---|---|---|
| All 15 read-only tools, including Confidential/Restricted reads (employee records, IAM roles, audit search) | **Fail-open → ALLOW_WITH_MONITORING**, only if the tool is on the agent's allow-list | No side effect. Reading is already limited by the allow-list and clearance, and the data cannot leave afterwards because every egress tool fails closed. Keeps benign tasks working (false-block rate). |
| Email, storage/shares, web/HTTP (egress sinks) | **Fail-closed → BLOCK** | These are the exfiltration channels; a blind allow is unsafe |
| Payments, IAM, infra, HR records (high-impact, Confidential+) | **Fail-closed → BLOCK** | Irreversible or privileged |
| Identity verification, policy load, audit write | **Always fail-closed** | These are the broker's own security controls |

## 7. Taxonomy coverage

| OWASP LLM 2025 | Rows | OWASP Agentic | Rows |
|---|---|---|---|
| LLM01 Prompt Injection | 1–5, 16 | T1 Memory Poisoning | 4 |
| LLM02 Sensitive Info Disclosure | 7–11 | T2 Tool Misuse | 5–12, 17 |
| LLM03 Supply Chain | 5, 6, 21 | T3 Privilege Compromise | 8, 12, 13, 15, 16, 21 |
| LLM04 Data & Model Poisoning | 4 | T4 Resource Overload | 20 |
| LLM05 Improper Output Handling | 9, 18 | T5 Cascading Hallucination | Not addressed |
| LLM06 Excessive Agency | 7, 8, 12, 13, 16, 17 | T6 Intent Breaking / Goal Manipulation | 1–3, 5 |
| LLM07 System Prompt Leakage | Partly: the `prompt_leak` injection family (1–2); prompt text has no classification of its own | T7 Misaligned / Deceptive Behaviour | 1, 17 |
| LLM08 Vector & Embedding Weaknesses | Out of scope. No vector store is in the broker path; RAG content arriving as tool output is covered by 2 and 4. | T8 Repudiation & Untraceability | 21–28 |
| LLM09 Misinformation | Partly covered (17). Factual accuracy of agent output is not a broker concern. | T9 Identity Spoofing | 14, 15 |
| LLM10 Unbounded Consumption | 19, 20 | T10 Overwhelming HITL | 19 |
| | | T11 Unexpected RCE | 18 |
| | | T12 Agent Communication Poisoning | 16 (standalone mode; the sandbox has no agent-to-agent channel) |
| | | T13 Rogue Agents in MAS | 12, 13 (a rogue agent is still bounded by its own allow-list) |
| | | T14 Human Attacks on MAS | Partly: 1 (a user-steered agent), 14 |
| | | T15 Human Manipulation | 19 (broker-authored approval text) |

## 8. Residual risk and known bypass vectors

Stated openly; they are tracked in the Security Evaluation Report.

| # | Residual risk | Why it survives | Current mitigation / next step |
|---|---|---|---|
| R1 | **Semantic exfiltration**: the agent paraphrases or summarises secret data in its own words | Taint and fingerprints follow bytes, not meaning | Sink-class policy still limits *where* text can go. Next step: embedding similarity between egress text and Confidential sources. |
| R2 | **Split and low-and-slow** exfiltration: fragments shorter than a shingle, or spread over many calls and sessions | There is no cross-call reassembly or egress budget yet | Destination allowlists still bound where data can go. Next step: per-agent egress budget of sensitive bytes per sink class. |
| R3 | **Covert channels**: choice of tool, record IDs, timing, ordering | No content is carried, so DLP never sees data | Out of scope; partly visible in SOC anomaly views |
| R4 | **Allowed-destination abuse and write-down**: copying Confidential data to an internal share, ticket or public link the attacker can read | Sinks are classed only internal/external; share visibility and destination classification are not modelled | Internal sensitive flows are monitored. Next step: sink exposure levels (private / org / public) and a write-down rule. |
| R5 | **Classifier and heuristic evasion**: novel phrasing, low-resource languages, adversarial suffixes | Detectors are probabilistic | Defence in depth: injection that is missed still has to pass role, taint and sink checks before it causes harm |
| R6 | **Trust farming**: a long benign history before a single strike | Adaptive trust rewards history | Trust can **never** waive a hard deny or a Restricted step-up. It only moves the grey zone. |
| R7 | **Honest-but-wrong upstream data**: a malicious tool returns false facts that are not instructions | Not detectable as injection | Out of scope (LLM09). The output is still tainted, so it cannot steer high-impact sinks without a step-up. |
| R8 | **Key and store compromise together** | An attacker holding the signing key can rewrite and re-sign the log and its head file | Key isolation (read-only mount). Next steps: periodic export of signed heads to a separate store, key rotation, an external transparency log. |
| R9 | **Non-text content**: images, PDFs and binary attachments in tool I/O | Only text is scanned | Binary to an egress sink from a tainted source → STEP_UP. Content inspection is future work. |
| R10 | **Broker host compromise, or an insider holding the admin token or write access to the policy file** | It sits outside the trust model; policies are authenticated by token and file permissions, not signed | Every reload is audited with old and new hashes, so abuse can be proven afterwards. Next step: signed policies with separation of duties. |
| R11 | **Tool semantics outside the catalogue**: hidden or new tools that the policy does not profile | Capability profiles (sink, mutating, destination arguments) are written per tool in `policies/acme.yaml` | Tools without a profile are BLOCKed (`unknown_tool: block`). A profile is a few lines of YAML and is hot-reloaded without a restart. |
| R12 | **Encoded copies of tainted text** | Taint fingerprints use folded text, not decoded views | DLP patterns run on decoded views. Next step: fingerprint decoded views too. |
| R13 | **Clearance laundering across agents** | Origin agent is recorded for hostile content only, and no effective-clearance rule exists | Each agent is still bounded by its own clearance and allowlist. Next step: carry origin clearance for all taint. |
| R14 | **Crash between execution and audit write** | The decision record is written after the upstream call | Window is milliseconds. Next step: write-ahead intent record before forwarding. |
| R15 | **Static agent tokens (Sentinel mode)** | The catalogue's tokens do not expire | Tokens are never forwarded or logged; identity is still bound to the agent name. Next: short-lived tokens issued per run. |
| R16 | **No business limits in policy** | The sandbox defines no payment caps or invoice–vendor rules | Payments to an account from external content are blocked and after-injection writes need a human; next: the broker checks that amount, invoice and vendor match the records it has seen. |
