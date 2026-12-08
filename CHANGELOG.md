# Changelog

## Final submission

### Detection
- **Argument provenance** (`detect/taint.py`): every identifier in a write is labelled by where the agent got it
  (a record field it read, free text someone else wrote, the injected span of such text, or the task itself).
  New signals `prov.injected_value`, `prov.untrusted_target`, `prov.untrusted_value`, `prov.copied_text`.
- **Business and sequence rules** (`detect/rules.py`, YAML-overridable): `biz.dest_other_record`,
  `biz.amount_mismatch`, `biz.change_then_pay`, `biz.alert_closure`, `biz.evidence_deletion`.
- **Obfuscation**: readable text hidden in base64/hex (`inj.encoded_text`); identifiers inside encoded segments and
  defanged links (`hxxp`, `[.]`, `[at]`) feed provenance.
- **Structure**: `inj.tool_directive` (data naming one of the agent's live tools next to an instruction).
- **SSRF** for web fetches in any IP spelling (`abuse.ssrf_metadata`, `abuse.ssrf_internal`).
- Sending mail to a record owner's own address no longer counts as leaking that address.
- **Exfiltration depth** (`detect/egress.py`): auto-loading beacons (`exf.beacon`); sensitive values matched after
  decoding and in any number format; a drip budget per agent and destination across runs (`exf.drip`).

### Output handling
- Spotlighting (`AEGIS_SPOTLIGHT`): suspicious untrusted output is framed for the agent as data.
- Redaction cuts at sentence level inside a field, keeping the legitimate text around an injection, and removes
  link-carrying sentences right after it.

### SOC dashboard
- Redesigned as six views (overview, agents and trust, live feed, run data flow, integrity, policy) with a
  decision drawer carrying the brief's decision card, signals with evidence and tags, and the chain fields.
  Light and dark themes; decisions carry icons as well as colour. Still one offline file.
- `/dashboard/verify` also returns the key fingerprint and head anchor; `policy_change` events carry a diff.

### Tooling
- `aegis audit explain LOG SEQ` (decision card), `aegis policy check FILE [--against LIVE]`.
- `scripts/eval.py` (passthrough / naive / Aegis × public, dev and frozen held-out red-team sets, Wilson
  intervals), `scripts/demo.py`, `scripts/report.py`,
  `scripts/latency_container.py`, `scripts/bronze_container.py`, `scripts/facts.py`; red-team sets in `redteam/`.
- `AEGIS_ABLATE` (evaluation only) switches layers off for ablation studies.
- libyaml parsing of tool outputs; CI with ruff, pytest and a Docker smoke test.

## First version (7 December)
- Aegis broker with Sentinel Sandbox integration, identity, least-privilege policy, detectors, decision engine,
  Ed25519 hash-chained audit log, SOC dashboard, Bronze milestone.
