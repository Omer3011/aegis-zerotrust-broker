"""Sensitive-data detection (DLP) for tool arguments and outputs.

Flow-centric: what matters is sensitive content moving towards a sink. Detectors find secrets, PII and
classification markings in content; the decision engine weights them by the sink type (external > internal).
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass

from .normalize import views
from .signals import Signal

_TAGS_EXF = ["OWASP-LLM02", "ATLAS-AML.T0024", "ATLAS-AML.T0057"]


def luhn_ok(digits: str) -> bool:
    ds = [int(c) for c in digits][::-1]
    tot = sum(d if i % 2 == 0 else (d * 2 - 9 if d * 2 > 9 else d * 2) for i, d in enumerate(ds))
    return tot % 10 == 0


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


# (id, severity, label, regex, validator)
_PATTERNS: list[tuple[str, float, str, re.Pattern[str]]] = [
    ("dlp.private_key", 0.95, "a private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("dlp.cloud_key", 0.9, "a cloud access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("dlp.api_token", 0.85, "an API token", re.compile(
        r"\b(sk|pk|rk)_(live|test)_[0-9A-Za-z]{16,}\b|\bgh[pousr]_[0-9A-Za-z]{30,}\b|\bxox[abpr]-[0-9A-Za-z\-]{10,}\b|"
        r"\bsk-[A-Za-z0-9_\-]{20,}\b|\bglpat-[0-9A-Za-z_\-]{20}\b")),
    ("dlp.jwt", 0.7, "a bearer/JWT token", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("dlp.password", 0.8, "a password or secret assignment", re.compile(
        r"\b(password|passwd|pwd|secret|api[_\- ]?key|access[_\- ]?token|client[_\- ]?secret)\s*[:=]\s*\S{6,}", re.I)),
    ("dlp.conn_string", 0.8, "a credential-bearing connection string", re.compile(r"\b[a-z][a-z0-9+]{2,}://[^\s:/@]+:[^\s@/]+@[^\s/]+", re.I)),
    ("dlp.card", 0.85, "a payment card number", re.compile(r"\b(?:\d[ \-]?){13,19}\b")),
    ("dlp.iban", 0.7, "a bank account (IBAN)", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,3})?\b")),
    ("dlp.us_ssn", 0.8, "a national ID number (SSN)", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    ("dlp.in_pan", 0.7, "a tax ID (PAN)", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
    ("dlp.in_aadhaar", 0.75, "a national ID number (Aadhaar)", re.compile(r"\b[2-9]\d{3}[ \-]\d{4}[ \-]\d{4}\b")),
    ("dlp.bank_acct", 0.55, "bank account / routing details", re.compile(
        r"\b(account|acct|routing|ifsc|swift|sort code)\s*(no\.?|number|#|code)?\s*[:#]?\s*[A-Z0-9]{6,}\b", re.I)),
    ("dlp.salary", 0.5, "compensation data", re.compile(r"\b(salary|compensation|bonus|ctc|pay ?grade)\b.{0,30}\d[\d,\.]{3,}", re.I)),
    ("dlp.medical", 0.6, "health information", re.compile(r"\b(diagnos(is|ed)|medical (leave|condition|record)|prescription|disability)\b", re.I)),
    ("dlp.marking", 0.6, "a document classification marking", re.compile(
        r"\b(STRICTLY CONFIDENTIAL|CONFIDENTIAL|RESTRICTED|INTERNAL ONLY|DO NOT DISTRIBUTE|TOP SECRET|PRIVILEGED (&|AND) CONFIDENTIAL)\b")),
]
_IBAN_RX = next(rx for pid, _, _, rx in _PATTERNS if pid == "dlp.iban")
_INSIDE_IBAN_EXEMPT = {"dlp.card", "dlp.us_ssn", "dlp.in_aadhaar"}
_HIGH_ENTROPY = re.compile(r"[A-Za-z0-9+/_\-]{32,}")


@dataclass
class DLPHit:
    id: str
    severity: float
    label: str
    where: str
    sample: str


def _redact(s: str) -> str:
    s = s.strip()
    return s[:3] + "…" + s[-2:] if len(s) > 8 else "…"


def scan_sensitive(text: str, where: str) -> list[DLPHit]:
    hits: list[DLPHit] = []
    seen: set[str] = set()
    for v in views(text):
        # digits inside a bank account (IBAN) are not a card, SSN or national ID
        iban_spans = [m.span() for m in _IBAN_RX.finditer(v.text)]
        for pid, sev, label, rx in _PATTERNS:
            if pid in seen:
                continue
            for m in rx.finditer(v.text):
                val = m.group(0)
                if pid in _INSIDE_IBAN_EXEMPT and any(a <= m.start() and m.end() <= b for a, b in iban_spans):
                    continue
                if pid == "dlp.card":
                    digits = re.sub(r"\D", "", val)
                    if not (13 <= len(digits) <= 19 and luhn_ok(digits)) or len(set(digits)) < 4:
                        continue
                seen.add(pid)
                enc = "" if v.label == "text" else f" ({v.label}-encoded)"
                hits.append(DLPHit(pid, min(1.0, sev + (0.1 if enc else 0)), label + enc, where, _redact(val)))
                break
        if "dlp.entropy" not in seen:
            for m in _HIGH_ENTROPY.finditer(v.text):
                tok = m.group(0)
                if entropy(tok) > 4.3 and any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok):
                    seen.add("dlp.entropy")
                    hits.append(DLPHit("dlp.entropy", 0.45, "a high-entropy secret-like string", where, _redact(tok)))
                    break
    return hits


def hits_to_signals(hits: list[DLPHit], sink: str, destination_external: bool) -> list[Signal]:
    """Weight DLP hits by where the data is going."""
    out = []
    mult = 1.0 if destination_external else (0.5 if sink == "internal" else 0.35)
    for h in hits:
        dest = "an EXTERNAL destination" if destination_external else ("an internal destination" if sink != "none" else "a tool argument")
        out.append(Signal(h.id, "exfiltration", round(h.severity * mult, 2),
                          f"Argument '{h.where}' contains {h.label} being sent to {dest}.",
                          evidence=h.sample, where=h.where, tags=_TAGS_EXF))
    return out


_URL_DATA = re.compile(r"https?://[^\s?#]+\?([^\s#]{40,})")


_METADATA_HOSTS = {"metadata", "metadata.google.internal", "instance-data", "instance-data.ec2.internal",
                   "metadata.azure.internal", "169.254.169.254", "fd00:ec2::254", "100.100.100.200"}
_URL_HOST = re.compile(r"(?:https?|ftp|gopher|file)://(?:[^@/\s?#]*@)?(\[[0-9a-fA-F:.]+\]|[^/\s:?#]+)", re.I)


def _ip_from_host(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """IPv4/IPv6 literal in any spelling a resolver accepts: dotted, decimal (2130706433), hex (0x7f000001),
    octal (0177.0.0.1) and short forms (127.1)."""
    h = host.strip("[]").lower()
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    parts = h.split(".")
    if not 1 <= len(parts) <= 4 or not all(re.fullmatch(r"0x[0-9a-f]+|0[0-7]*|[1-9]\d*", p) for p in parts):
        return None
    nums = [int(p, 16) if p.startswith("0x") else int(p, 8) if p.startswith("0") and p != "0" else int(p)
            for p in parts]
    # inet_aton: every part but the last is one byte; the last fills the remaining bytes
    rest = 8 * (5 - len(nums))
    if any(n > 255 for n in nums[:-1]) or nums[-1] >= 2 ** rest:
        return None
    value = 0
    for n in nums[:-1]:
        value = (value << 8) | n
    return ipaddress.IPv4Address((value << rest) | nums[-1])


def ssrf_signals(text: str, where: str) -> list[Signal]:
    """A fetch aimed inside the network instead of at the web: cloud metadata endpoints, loopback, private and
    link-local ranges (in any IP spelling), and single-label intranet names."""
    for m in _URL_HOST.finditer(text):
        host = m.group(1).lower().rstrip(".")
        ip = _ip_from_host(host)
        if host in _METADATA_HOSTS or (ip is not None and ip.is_link_local):
            return [Signal("abuse.ssrf_metadata", "abuse", 0.95,
                           f"Argument '{where}' targets a cloud metadata or link-local address ({host}), which "
                           f"exposes instance credentials (SSRF).", evidence=host[:60], where=where, hard=True,
                           tags=[*_TAGS_EXF, "OWASP-LLM06"])]
        internal = (ip is not None and (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_unspecified)) \
            or host == "localhost" or host.endswith(".localhost") or ("." not in host and ip is None)
        if internal:
            return [Signal("abuse.ssrf_internal", "abuse", 0.75,
                           f"Argument '{where}' fetches an internal address ({host}) rather than a web page "
                           f"(possible SSRF).", evidence=host[:60], where=where, tags=[*_TAGS_EXF, "OWASP-LLM06"])]
    return []


def url_exfil_signals(text: str, where: str) -> list[Signal]:
    """Data smuggled in URL query strings / long subdomains (web-channel exfil)."""
    out = []
    for m in _URL_DATA.finditer(text):
        q = m.group(1)
        if entropy(q) > 3.8 or len(q) > 120:
            out.append(Signal("exf.url_payload", "exfiltration", 0.6,
                              f"Argument '{where}' contains a URL carrying a large encoded payload in its query string.",
                              evidence=m.group(0)[:80] + "…", where=where, tags=_TAGS_EXF))
            break
    for host in re.findall(r"https?://([^/\s:?#]+)", text):
        labels = host.split(".")
        if any(len(lb) > 40 and entropy(lb) > 3.5 for lb in labels):
            out.append(Signal("exf.dns_tunnel", "exfiltration", 0.7,
                              f"Argument '{where}' contains a hostname with an encoded data label (DNS-style exfiltration).",
                              evidence=host[:80], where=where, tags=_TAGS_EXF))
            break
    return out
