"""Audit log verifier. Detects modification, insertion, deletion, reordering and tail truncation.

Only the Ed25519 *public* key is needed, so verifiers cannot forge records.
"""

from __future__ import annotations

import base64
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .log import GENESIS, Head, record_digest


@dataclass
class Finding:
    line: int
    kind: str  # modified | inserted | deleted | reordered | truncated | bad_signature | malformed | foreign
    detail: str


@dataclass
class VerifyResult:
    ok: bool
    records: int
    last_seq: int
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {**asdict(self), "findings": [asdict(f) for f in self.findings]}


def _sig_ok(pub: Ed25519PublicKey, sig_b64: str, data: bytes) -> bool:
    try:
        pub.verify(base64.b64decode(sig_b64), data)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify(path: Path, pub: Ed25519PublicKey, head_path: Path | None = None) -> VerifyResult:
    path = Path(path)
    head_path = head_path or path.with_name(path.name + ".head")
    findings: list[Finding] = []
    prev_hash = GENESIS
    expected_seq = 0
    log_id: str | None = None
    count = 0
    last_seq = -1
    seen_seqs: set[int] = set()

    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    for lineno, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue
        count += 1
        try:
            rec = json.loads(raw)
            seq, h = rec["seq"], rec["hash"]
        except (json.JSONDecodeError, KeyError, TypeError) as e:
            findings.append(Finding(lineno, "malformed", f"unparseable record: {e}"))
            continue

        if log_id is None:
            log_id = rec.get("log_id")
        elif rec.get("log_id") != log_id:
            findings.append(Finding(lineno, "foreign", "record belongs to a different log"))

        recomputed = record_digest(rec)
        content_ok = recomputed == h
        sig_ok = _sig_ok(pub, rec.get("sig", ""), bytes.fromhex(h)) if len(h) == 64 else False

        if not content_ok:
            findings.append(Finding(lineno, "modified", f"seq {seq}: content does not match its hash"))
        elif not sig_ok:
            findings.append(Finding(lineno, "bad_signature", f"seq {seq}: signature invalid (forged record)"))

        if seq != expected_seq:
            if seq < expected_seq:
                findings.append(Finding(lineno, "reordered", f"seq {seq} appears after seq {expected_seq - 1}"))
            elif content_ok and sig_ok and rec.get("prev_hash") != prev_hash:
                missing = [n for n in range(expected_seq, seq) if n not in seen_seqs]
                if missing:
                    findings.append(
                        Finding(lineno, "deleted", f"records seq {missing[0]}..{missing[-1]} are missing")
                    )
            else:
                findings.append(Finding(lineno, "reordered", f"expected seq {expected_seq}, got {seq}"))
        elif rec.get("prev_hash") != prev_hash:
            kind = "inserted" if not sig_ok else "reordered"
            findings.append(Finding(lineno, kind, f"seq {seq}: hash chain broken (prev_hash mismatch)"))

        if isinstance(seq, int):
            seen_seqs.add(seq)
        prev_hash = h
        expected_seq = seq + 1 if isinstance(seq, int) else expected_seq + 1
        last_seq = max(last_seq, seq if isinstance(seq, int) else -1)

    # Tail truncation / head check
    if head_path.exists():
        try:
            hd = json.loads(head_path.read_text(encoding="utf-8"))
            head = Head(hd["log_id"], hd["seq"], hd["hash"], hd["sig"])
            if not _sig_ok(pub, head.sig, head.signed_payload()):
                findings.append(Finding(0, "modified", "head file signature invalid"))
            elif head.seq > last_seq:
                findings.append(
                    Finding(count, "truncated", f"log ends at seq {last_seq} but signed head says {head.seq}")
                )
            elif head.seq == last_seq and head.hash != prev_hash:
                findings.append(Finding(count, "modified", "last record hash differs from signed head"))
        except (json.JSONDecodeError, KeyError) as e:
            findings.append(Finding(0, "malformed", f"head file unreadable: {e}"))
    else:
        findings.append(Finding(0, "truncated", "signed head file missing; cannot rule out tail truncation"))

    return VerifyResult(ok=not findings, records=count, last_seq=last_seq, findings=findings)
