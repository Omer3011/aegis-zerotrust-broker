# Security policy

Aegis is a security broker, so reports about ways around it are welcome.

**Reporting.** Please open a private security advisory on this repository (GitHub → Security → Report a
vulnerability) rather than a public issue. Include the tool call or content that got through, the decision Aegis
recorded (`aegis audit explain LOG SEQ`), and the policy in use.

**In scope.** Identity bypass, policy bypass, an attack that reaches a sink without a BLOCK or STEP_UP, audit-log
tampering that `aegis audit verify` does not detect, and crashes that make a fail-closed tool fail open.

**Known limits.** See the "known bypasses" section of the evaluation report: paraphrased exfiltration, slow
multi-run drip, and attacks that use a legitimately granted tool with values that are genuinely on file (for
example paying a real invoice the user did not ask to pay) can still pass without a human in the loop.

**Secrets.** Never commit signing keys, agent tokens or `.sentinel/` state. Keys belong on their own volume.
