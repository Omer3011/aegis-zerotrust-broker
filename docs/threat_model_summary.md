# Aegis Threat Model: Summary

Full model: [threat_model.md](threat_model.md)

**System.** There are five Acme Global agents: Finance, HR, Cloud Operations, Security Investigator and Customer Support. They reach 26 mock tools through one MCP server. The tool categories are payments, HR records, IAM, infra, email, storage, web, ticketing and lookup. Resources are classed Public, Internal, Confidential or Restricted. Aegis is the only path between agents and tools. Each call gets one of four outcomes: **ALLOW**, **ALLOW_WITH_MONITORING**, **STEP_UP** or **BLOCK**. Every outcome comes with a plain-language explanation.

**Trust boundaries.** There are seven:
- TB1 agent ↔ broker (signed identity token)
- TB2 broker ↔ upstream tools (pinned manifests, quarantine, no token passthrough)
- TB3 tool output → agent (untrusted; per-value taint)
- TB4 policy admin plane (admin token, no-downgrade, atomic hot reload)
- TB5 audit log and its key (Ed25519 + hash chain + signed head)
- TB6 step-up approver (sees only explanations written by the broker)
- TB7 agent ↔ agent (hostile-content fingerprints shared across agents, with the agent that read them)

**Taxonomy mapping.** There are 28 threats. Each one is mapped to OWASP LLM Top 10 (2025), OWASP Agentic T1–T15 and MITRE ATLAS. The mapping covers LLM01–06 and LLM10 (LLM07 partly), and Agentic T1–T4, T6–T13 (T14 and T15 partly). LLM08 and T5 are not addressed and LLM09 is partly covered; the full model gives the reasons.

| Threat class | Key IDs | Aegis control | Default outcome |
|---|---|---|---|
| Direct / indirect / obfuscated prompt injection | LLM01 · T6 · AML.T0051.000/.001, T0068 | Normalise → heuristics (optional ONNX classifier). Injected blocks redacted from tool outputs. After an injection in a run, writes and egress need a human. | Monitor → STEP_UP → BLOCK, depending on where the tainted data is sent |
| Memory / stored-content poisoning | LLM04 · T1 · AML.T0080 | Hostile-content fingerprints (per run in Sentinel mode; shared across sessions in standalone mode); matching content is re-tainted when read back | as above |
| Tool-description poisoning, rug-pull | LLM03 · T2 · AML.T0110, T0010.005 | *Standalone mode:* manifest scanning and SHA-256 pinning; quarantined tools hidden and blocked until admin re-approval | BLOCK (tool quarantined) |
| Exfiltration: email, storage/shares, URL query strings, encoded args, split payloads | LLM02, LLM06 · T2 · AML.T0086, T0057, T0025 | Flow DLP that weighs source class × sink (internal/external) × taint. Bounded decoding. Shingle fingerprints. Destination allowlists. | BLOCK (Restricted or credentials external; Confidential by email or web) / STEP_UP (Confidential to the record's own owner, customer replies) |
| Out-of-role use, IAM / role escalation | LLM06 · T3 · AML.T0053, T0012, T0081 | Deny-by-default per-agent allowlist. Hard deny on self-grants and wildcard/admin grants; broad grants need a human. | BLOCK; broad grant → STEP_UP; scoped Cloud Ops grant → MONITOR |
| Identity spoofing, token replay | T9 · AML.T0073, T0091.000 | Sentinel mode: catalogue token must match the claimed agent. Standalone mode: signature, expiry, age, issuer, audience, single-use `jti`. Tokens never forwarded upstream. | BLOCK |
| Cross-agent confused deputy | T12 · AML.T0051.001 | *Standalone mode:* shared hostile-content fingerprints name the agent that read the injected content | STEP_UP / BLOCK |
| Excessive agency, RCE through infra tools | LLM06, LLM05 · T2, T7, T11 · AML.T0048, T0050 | Per-grant argument constraints and rate limits (engine feature; `acme.yaml` sets a payment minimum), bulk targets, command/SQL/path/SSRF patterns | STEP_UP over soft limit, BLOCK over hard limit |
| Broker DoS, step-up flooding | LLM10 · T4, T10 · AML.T0029, T0034 | Request size cap; decode and time budgets; rate limits; per-agent step-up cap | Rejected / BLOCK, plus the tool's fail mode |
| Policy tampering | T3, T8 · AML.T0081 | Admin token, schema check, no downgrade, atomic swap, every reload audited | Reload rejected; old policy stays |
| Audit-key compromise; log modify / insert / delete / reorder / truncate | T8 · AML.T0055 (ATT&CK T1070) | Hash + signature per record, `prev_hash`, `seq`, signed head file | `aegis audit verify` fails |

**Fail modes.** The 15 read-only tools fail open with monitoring, and only if the tool is on the agent's allow-list (reads have no side effect, and the data cannot leave because egress fails closed). Egress tools (email, storage, web) and high-impact tools (payments, IAM, infra, HR) fail closed. Identity checks, policy loading and audit writing always fail closed.

**Known bypasses (residual).**
- Semantic paraphrase exfiltration
- Split and low-and-slow exfiltration (no egress budget yet)
- Covert channels (tool choice, timing)
- Abuse of allowlisted internal sinks
- Novel injection phrasing (each step is still bounded by role, taint and sink checks)
- Trust farming (trust never waives a hard deny)
- Non-text payloads
- Holder of the signing key rewriting the log and its head
- Unsigned policies (admin token only), no clearance lineage across agents, audit record written after execution
- In-role misuse with plausible values (no payment caps or invoice–vendor matching yet), static catalogue tokens in Sentinel mode
