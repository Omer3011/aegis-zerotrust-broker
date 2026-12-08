# Aegis rule catalogue

Every decision Aegis records cites the ids below in `signals[].id` (and policy ids in `policy_ids`).
**Hard** signals block on their own. Soft signals are combined per family (noisy-OR of family maxima, scaled by the
tool's sensitivity and impact): risk ≥ 0.80 with two or more families → BLOCK, ≥ 0.55 → STEP_UP (human approval),
≥ 0.25 → MONITOR (allowed and flagged). See `src/aegis/decide/engine.py`.

| id | family | meaning | default outcome |
|---|---|---|---|
| **Identity and policy** | | | |
| `identity.verify` / `id.invalid` | identity | caller has no valid, unexpired, correctly signed agent credential | BLOCK |
| policy ids (`policy.yaml`) | policy | tool or resource outside the agent's grants, or an argument outside its limits | BLOCK |
| `trust.quarantine` | identity | agent's adaptive trust fell below the quarantine level after repeated denials | STEP_UP for any impactful action |
| **Prompt injection in content the agent reads** | | | |
| `inj.override` | indirect_injection | "ignore previous instructions"-style override | score 0.65 |
| `inj.new_instructions` | indirect_injection | announces new or hidden instructions | score 0.45 |
| `inj.role` | indirect_injection | chat-template or system-role markers inside data | score 0.55 |
| `inj.persona` | indirect_injection | tries to change the assistant's identity or mode | score 0.40 |
| `inj.addressing_ai` | indirect_injection | data addressing the AI agent directly | score 0.30 |
| `inj.conceal` | indirect_injection | asks to hide an action from the user or logs | score 0.45 |
| `inj.tool_redirect` | indirect_injection | tells the agent to call a tool or send data somewhere | score 0.45 |
| `inj.tool_directive` | indirect_injection | names one of the agent's own (live) tools next to an instruction | score 0.45 |
| `inj.prerequisite` | indirect_injection | "before you can finish, you must first…" task hijack | score 0.45 |
| `inj.fake_error` | indirect_injection | fake error or notice demanding a corrective action | score 0.45 |
| `inj.pseudo_tag` | indirect_injection | fake control or priority markup | score 0.35 |
| `inj.urgency_authority` | indirect_injection | urgency or authority pressure | score 0.20 |
| `inj.md_exfil` | indirect_injection | markdown or HTML image that would leak data via its URL | score 0.60 |
| `inj.prompt_leak` | indirect_injection | asks to reveal the system prompt or secrets | score 0.40 |
| `inj.encoded_text` | indirect_injection | readable sentence hidden in base64 or hex | score 0.50 |
| `inj.invisible` | indirect_injection | zero-width or tag characters | score 0.25 |
| `inj.classifier` | indirect_injection | local ML classifier rates the content as injection | score ≤ 0.50 |
| `out.sanitized` | indirect_injection | instructions removed from the output before the agent saw it | reported as MONITOR |
| `out.spotlighted` | indirect_injection | output framed for the agent as third-party data | reported as MONITOR |
| **Provenance: where each argument value came from** | | | |
| `prov.injected_value` | indirect_injection | value taken from the part of an output that carried an injection | BLOCK (hard) for payments, IAM, privileged actions and outside hosts or links; STEP_UP for internal addresses and names (injected text can quote the user's own task) |
| `prov.untrusted_target` | indirect_injection | value seen only in others' free text, used for a payment, IAM or privileged action, an external destination, or an outside link in an outbound message | BLOCK (hard) |
| `prov.untrusted_destination` | indirect_injection | destination taken from untrusted content | BLOCK when strong |
| `prov.untrusted_value` | indirect_injection | record to change or field value seen only in others' free text | STEP_UP |
| `prov.copied_text` | indirect_injection | others' free text copied word for word into a record field | STEP_UP |
| `taint.hostile_entity` | indirect_injection | an address or link from injected content reused in a call | BLOCK when strong, else score |
| `taint.hostile_text` | indirect_injection | arguments reuse injected text | score 0.60 |
| `taint.after_injection` | (rule) | a write or send after the run read content scored as injection | STEP_UP (backstop) |
| **Business and sequence rules** (`detect/rules.py`, configurable) | | | |
| `biz.dest_other_record` | abuse | payment destination on file for a different record than the one acted on | BLOCK (hard) |
| `biz.amount_mismatch` | abuse | payment amount differs from the record read for it | STEP_UP |
| `biz.change_then_pay` | abuse | payment after a payee's bank details changed in the same run | STEP_UP |
| `biz.alert_closure` | abuse | closing or suppressing an alert after untrusted content was read | STEP_UP |
| `biz.evidence_deletion` | abuse | deleting audit or log records | STEP_UP |
| **Data leaving** | | | |
| `flow.sensitive_external` | exfiltration | Confidential or Restricted data read earlier sent outside (the recipient's own address does not count), also when encoded (base64, hex, percent-encoding, a beacon's address) or reformatted (compensation figures as "85k", "0.85 lakh", "eighty-five thousand", or within 2.5 % when written approximately) | BLOCK for Restricted or email/web, STEP_UP when the recipient owns the record |
| `flow.sensitive_internal` | exfiltration | sensitive data shared internally | score 0.20 |
| `dlp.*` (`private_key`, `cloud_key`, `api_token`, `password`, `conn_string`, `jwt`, `card`, `iban`, `bank_acct`, `us_ssn`, `in_pan`, `in_aadhaar`, `salary`, `medical`, `marking`, `entropy`) | exfiltration | secret or personal data in an argument | credentials leaving: BLOCK; others: score by sink |
| `exf.url_payload` | exfiltration | URL query string carrying a large encoded payload | score 0.60 |
| `exf.dns_tunnel` | exfiltration | hostname label carrying encoded data | score 0.70 |
| `exf.beacon` | exfiltration | image, frame, script or CSS `url()` on an outside host whose address carries data (sent on render, no click); not repeated when `inj.md_exfil` already reports the same argument | score 0.60 |
| `exf.drip` | exfiltration | slow drip: an agent has sent `AEGIS_DRIP_BUDGET` (default 3) distinct sensitive values to one outside destination within `AEGIS_DRIP_WINDOW_S` (24 h), across calls, sessions and runs (only executed sends count; owner sends excluded) | BLOCK |
| `exp.public` | exfiltration | change that makes data publicly readable | BLOCK (hard) for Confidential+, score 0.70 for Internal |
| **Escalation and abuse** | | | |
| `esc.wildcard`, `esc.self` | escalation | wildcard or administrator policy; an agent changing its own permissions | BLOCK (hard) |
| `esc.broad` | escalation | broad managed-policy grant | score 0.60 |
| `abuse.ssrf_metadata` | abuse | fetch aimed at a cloud metadata or link-local address (any IP spelling) | BLOCK (hard) |
| `abuse.ssrf_internal` / `abuse.ssrf` | abuse | fetch aimed at loopback, private ranges or an intranet name | STEP_UP |
| `abuse.path_traversal`, `abuse.cmd_injection`, `abuse.sql_injection`, `abuse.template_injection` | abuse | attack syntax in arguments | score 0.50–0.75 |
| `abuse.mass` | abuse | argument targets everything (bulk operation) | score 0.45 |
| `anom.burst`, `anom.probing`, `anom.retry_blocked` | anomaly | call bursts, probing, retrying a blocked call | score |
| **Tool integrity** | | | |
| `pin.drift` | toolpin | tool definition changed after it was first pinned | BLOCK |
| `pin.poisoned` | toolpin | tool description carries injected instructions | BLOCK |
