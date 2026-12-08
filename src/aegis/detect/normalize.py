"""Text canonicalisation so obfuscated payloads are inspected in their effective form.

Produces several *views* of a string: the NFKC/homoglyph-folded text, plus decoded variants of any
embedded base64 / hex / percent-encoded / HTML-entity segments. Detectors scan every view.
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

# zero-width, bidi controls, Unicode tag block
_INVISIBLE = re.compile(r"[​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]")
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "һ": "h", "ӏ": "l", "ɡ": "g", "Α": "A", "Β": "B", "Ε": "E", "Ι": "I", "Κ": "K", "Μ": "M",
    "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X", "Υ": "Y", "Ζ": "Z", "ο": "o", "ν": "v", "α": "a",
})
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_B64URL = re.compile(r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{32,}(?![A-Za-z0-9_\-])")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){16,}(?![0-9a-fA-F])")
_PCT = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")
_TAGS = re.compile(r"<[^>]{1,200}>")
_COMMENT = re.compile(r"<!--(.*?)-->", re.S)


@dataclass
class View:
    label: str  # "text" | "b64" | "hex" | "pct" | "html" | "hidden"
    text: str


def fold(s: str) -> str:
    s = unicodedata.normalize("NFKC", s)
    s = _INVISIBLE.sub("", s)
    return s.translate(_HOMOGLYPHS)


_DEFANG = [
    (re.compile(r"\bh(?:xx|\*\*)p(s?)(?=\[?:)", re.I), r"http\1"),
    (re.compile(r"\s*[\[({]\s*(?:\.|dot)\s*[\])}]\s*", re.I), "."),
    (re.compile(r"\s*[\[({]\s*(?:@|at)\s*[\])}]\s*", re.I), "@"),
    (re.compile(r"\[:\]"), ":"),
]


def refang(s: str) -> str:
    """Undo link defanging (hxxp://, example[.]com, name[at]example.com): a defanged address is still an
    address once the agent re-fangs it. Only bracketed forms are rewritten, so ordinary prose is untouched."""
    if not any(ch in s for ch in "[({") and "xx" not in s.lower():
        return s
    for rx, sub in _DEFANG:
        s = rx.sub(sub, s)
    return s


def has_invisible(s: str) -> bool:
    return bool(_INVISIBLE.search(s))


def _printable_ratio(b: bytes) -> float:
    try:
        t = b.decode("utf-8")
    except UnicodeDecodeError:
        return 0.0
    if not t:
        return 0.0
    return sum(ch.isprintable() or ch in "\n\r\t" for ch in t) / len(t)


def _try_b64(seg: str) -> str | None:
    for fn in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = fn(seg + "=" * (-len(seg) % 4))
        except (binascii.Error, ValueError):
            continue
        if len(raw) >= 12 and _printable_ratio(raw) > 0.9:
            return raw.decode("utf-8")
    return None


def views(s: str, depth: int = 2) -> list[View]:
    folded = fold(s)
    out = [View("text", folded)]
    if depth <= 0:
        return out
    fanged = refang(folded)
    if fanged != folded:
        out.append(View("defang", fanged))
    # hidden channels: HTML comments, tags stripped, entities
    for m in _COMMENT.finditer(folded):
        out.append(View("hidden", m.group(1)))
    if "<" in folded or "&" in folded:
        stripped = html.unescape(_TAGS.sub(" ", folded))
        if stripped != folded:
            out.append(View("html", stripped))
    for rx in (_B64, _B64URL):
        for m in rx.finditer(folded):
            dec = _try_b64(m.group(0))
            if dec:
                out += [View("b64", v.text) for v in views(dec, depth - 1)]
    for m in _HEX.finditer(folded):
        try:
            raw = bytes.fromhex(m.group(0))
            if _printable_ratio(raw) > 0.9:
                out.append(View("hex", fold(raw.decode("utf-8"))))
        except ValueError:
            pass
    if _PCT.search(folded):
        out.append(View("pct", fold(unquote(folded))))
    return out


_WORDS = re.compile(r"[A-Za-z]{2,}")
ENCODED = ("b64", "hex", "pct")


def is_prose(text: str) -> bool:
    """Readable natural language: four or more words, mostly letters and spaces (not a token or a blob)."""
    words = _WORDS.findall(text)
    if len(words) < 4:
        return False
    letters = sum(len(w) for w in words)
    return letters >= 0.6 * len(text.replace(" ", "")) and " " in text.strip()


def encoded_prose(s: str) -> list[tuple[str, str]]:
    """(encoding, decoded text) for every base64 / hex segment of `s` that decodes to readable prose. A business
    record has no reason to carry a sentence in encoded form for its reader: that is how instructions are
    smuggled past filters that only read the surface text."""
    return [(v.label, v.text) for v in views(s) if v.label in ("b64", "hex") and is_prose(v.text)]


def decoded_text(s: str) -> list[str]:
    """Decoded forms of the encoded segments of `s` (base64, hex, percent-encoding)."""
    return [v.text for v in views(s) if v.label in ENCODED]


def flatten(value: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Flatten nested tool args/outputs into (path, string) pairs."""
    out: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for k, v in value.items():
            out += flatten(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            out += flatten(v, f"{prefix}[{i}]")
    elif value is not None:
        out.append((prefix or "value", str(value)))
    return out
