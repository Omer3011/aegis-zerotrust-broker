"""Tamper-evident append-only audit log (JSON Lines).

Each line is one flat record (Sentinel audit contract):
  {"seq", "ts", <event fields: run_id, agent, tool, decision, reason, ...>, "kind", "schema", "log_id",
   "prev_hash", "hash", "sig"}
``seq`` starts at 0 and increases by 1.

* ``hash`` = SHA-256 over the RFC 8785 canonical JSON of the record without ``hash``/``sig``.
* ``prev_hash`` links to the previous record's ``hash`` (genesis: 64 zeros + log id).
* ``sig`` = Ed25519 signature over ``hash`` (verifier needs only the public key).
* After every flush a signed *head* file (``<log>.head``) records the latest seq/hash, so truncation of
  the tail is detectable even though the log itself is just a file.

A single writer (lock-protected) serialises appends so concurrent requests cannot fork the chain.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64
SCHEMA = "aegis.audit/2"
RESERVED = ("seq", "ts", "kind", "schema", "log_id", "prev_hash", "hash", "sig")


def canonical(obj: Any) -> bytes:
    return rfc8785.dumps(obj)


def record_digest(rec: dict[str, Any]) -> str:
    body = {k: v for k, v in rec.items() if k not in ("hash", "sig")}
    return hashlib.sha256(canonical(body)).hexdigest()


def load_or_create_key(path: Path | None) -> Ed25519PrivateKey:
    if path and path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        assert isinstance(key, Ed25519PrivateKey)
        return key
    key = Ed25519PrivateKey.generate()
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    return key


def public_pem(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def load_public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    assert isinstance(key, Ed25519PublicKey)
    return key


@dataclass
class Head:
    log_id: str
    seq: int
    hash: str
    sig: str

    def signed_payload(self) -> bytes:
        return canonical({"log_id": self.log_id, "seq": self.seq, "hash": self.hash})


class AuditLog:
    def __init__(self, path: Path, key: Ed25519PrivateKey, public_key_path: Path | None = None):
        self.path = Path(path)
        self.head_path = self.path.with_name(self.path.name + ".head")
        self.key = key
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        public_key_path = Path(public_key_path) if public_key_path else None
        self._rotate_if_rekeyed(public_key_path)
        if public_key_path:
            public_key_path.parent.mkdir(parents=True, exist_ok=True)
            public_key_path.write_bytes(public_pem(key))
        self._seq, self._prev, self.log_id = self._resume()
        self._listeners: list[Any] = []

    def _signed_by_current_key(self) -> bool:
        last = None
        with self.path.open("rb") as f:
            for line in f:
                if line.strip():
                    last = line
        if last is None:
            return True
        try:
            rec = json.loads(last)
            self.key.public_key().verify(base64.b64decode(rec["sig"]), bytes.fromhex(rec["hash"]))
            return True
        except Exception:
            return False

    def _rotate_if_rekeyed(self, public_key_path: Path | None) -> None:
        """A new signing key (e.g. a container restarted without a persistent key) cannot extend a chain
        signed by the old key. Move the old log, its head and its public key aside under a timestamp, so
        they stay verifiable with the old key, and start a new log."""
        if not (self.path.exists() and self.path.stat().st_size > 0) or self._signed_by_current_key():
            return
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        rotated = self.path.with_name(f"{self.path.stem}-{stamp}{self.path.suffix}")
        self.path.rename(rotated)
        if self.head_path.exists():
            self.head_path.rename(rotated.with_name(rotated.name + ".head"))
        if public_key_path is not None and public_key_path.exists() and public_key_path.read_bytes() != public_pem(self.key):
            public_key_path.rename(public_key_path.with_name(f"{public_key_path.stem}-{stamp}{public_key_path.suffix}"))

    # -- state -------------------------------------------------------------------------------------
    def _resume(self) -> tuple[int, str, str]:
        if not self.path.exists() or self.path.stat().st_size == 0:
            log_id = uuid.uuid4().hex
            return -1, GENESIS, log_id
        last = None
        first = None
        with self.path.open("rb") as f:
            for line in f:
                if line.strip():
                    last = line
                    if first is None:
                        first = line
        assert last is not None and first is not None
        rec, first_rec = json.loads(last), json.loads(first)
        return rec["seq"], rec["hash"], first_rec["log_id"]

    def subscribe(self, fn: Any) -> None:
        self._listeners.append(fn)

    # -- append ------------------------------------------------------------------------------------
    def append(self, kind: str, event: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            seq = self._seq + 1
            body = json.loads(json.dumps(event, default=str))  # make JSON-safe
            rec: dict[str, Any] = {
                "seq": seq,
                "ts": datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z"),
                **{(f"event_{k}" if k in RESERVED else k): v for k, v in body.items()},
                "kind": kind,
                "schema": SCHEMA,
                "log_id": self.log_id,
                "prev_hash": self._prev,
            }
            rec["hash"] = record_digest(rec)
            rec["sig"] = base64.b64encode(self.key.sign(bytes.fromhex(rec["hash"]))).decode()
            line = json.dumps(rec, separators=(",", ":"), ensure_ascii=False) + "\n"
            self._write_durable(line)
            self._seq, self._prev = seq, rec["hash"]
            self._write_head()
        for fn in list(self._listeners):
            try:
                fn(rec)
            except Exception:  # listeners (dashboard) must never break auditing
                pass
        return rec

    def _write_durable(self, line: str) -> None:
        """Append one record and fsync it before returning (the record is durable before the call is answered).
        On POSIX the append handle is kept open between records and reopened if the file was moved or replaced;
        Windows cannot rename a file another handle holds open (log rotation), so there it is reopened per record."""
        if os.name == "nt":
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
                os.fsync(f.fileno())
            return
        fh = getattr(self, "_fh", None)
        try:
            if fh is None or fh.closed or not self.path.exists() or os.fstat(fh.fileno()).st_size != self.path.stat().st_size:
                if fh is not None and not fh.closed:
                    fh.close()
                fh = self._fh = self.path.open("a", encoding="utf-8")
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        except OSError:
            if fh is not None and not fh.closed:
                fh.close()
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
                os.fsync(f.fileno())
            self._fh = None

    def _write_head(self) -> None:
        head = Head(self.log_id, self._seq, self._prev, "")
        head.sig = base64.b64encode(self.key.sign(head.signed_payload())).decode()
        tmp = self.head_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(head.__dict__), encoding="utf-8")
        os.replace(tmp, self.head_path)
